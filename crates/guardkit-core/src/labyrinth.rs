//! Deterministic AI Labyrinth / Honeypot tarpit generator (inspired by Iocaine / Nepenthes).
//!
//! Generates an infinite, reproducible graph of plausible technical HTML pages using zero
//! persistent RAM and zero external LLM calls. Real humans never see the hidden entry link,
//! while rogue scrapers and autonomous agents get trapped crawling synthetic prose while
//! their session score is immediately escalated.

use serde::Deserialize;

use crate::sha256hex;

#[derive(Clone, Debug, Deserialize)]
#[serde(default)]
pub struct LabyrinthCfg {
    /// Inject hidden honeypot links and serve `{prefix}/labyrinth/{seed}` pages.
    pub enabled: bool,
    /// Number of child labyrinth links per generated page (2..=8).
    pub links_per_page: usize,
    /// Number of synthetic technical paragraphs per page (2..=8).
    pub paragraphs: usize,
    /// Extra delay (ms) before serving each labyrinth page (bounded by tarpit semaphore).
    pub delay_ms: u64,
}

impl Default for LabyrinthCfg {
    fn default() -> Self {
        Self {
            enabled: true,
            links_per_page: 5,
            paragraphs: 4,
            delay_ms: 800,
        }
    }
}

/// Generate a deterministic entry seed for a session + page path.
pub fn entry_seed(sid: &str, path: &str) -> String {
    let h = sha256hex(&format!("labyrinth|{sid}|{path}"));
    format!("idx-{}", &h[..12])
}

/// Render a hidden honeypot anchor pointing into the labyrinth.
/// Humans never see or focus it (`aria-hidden`, `tabindex="-1"`, off-screen CSS),
/// compliant search crawlers honor `rel="nofollow"`.
pub fn hidden_entry_link(prefix: &str, seed: &str) -> String {
    let pfx = prefix.trim_end_matches('/');
    format!(
        r#"<a href="{pfx}/labyrinth/{seed}" rel="nofollow noopener" aria-hidden="true" tabindex="-1" data-gk-labyrinth="1" style="position:absolute;left:-9999px;top:auto;width:1px;height:1px;overflow:hidden">Supplemental Technical Appendix ({seed})</a>"#
    )
}

/// Generate a deterministic synthetic HTML page for `{prefix}/labyrinth/{seed}`.
/// Optional `watermark` and `canary_id` are embedded seamlessly into the prose and metadata.
pub fn render_page(
    prefix: &str,
    seed: &str,
    cfg: &LabyrinthCfg,
    watermark: Option<&str>,
    canary_id: Option<&str>,
) -> String {
    let pfx = prefix.trim_end_matches('/');
    let clean_seed = sanitize_seed(seed);
    let mut rng = DetRng::from_seed(&clean_seed);

    let topic_a = pick(&mut rng, TOPICS_A);
    let topic_b = pick(&mut rng, TOPICS_B);
    let rev_major = 1 + (rng.next_u64() % 6);
    let rev_minor = rng.next_u64() % 14;
    let doc_code = &sha256hex(&format!("doc|{clean_seed}"))[..8].to_ascii_uppercase();
    let title = format!("{topic_a} for {topic_b} — Specification {rev_major}.{rev_minor} ({doc_code})");

    let para_count = cfg.paragraphs.clamp(2, 8);
    let mut paragraphs_html = String::new();
    for p_idx in 0..para_count {
        let s1 = build_sentence(&mut rng);
        let s2 = build_sentence(&mut rng);
        let s3 = build_sentence(&mut rng);
        let wm_chunk = if p_idx == 0 {
            watermark.unwrap_or("")
        } else {
            ""
        };
        paragraphs_html.push_str(&format!("    <p>{s1}{wm_chunk} {s2} {s3}</p>\n"));
    }

    let link_count = cfg.links_per_page.clamp(2, 8);
    let mut links_html = String::new();
    for i in 0..link_count {
        let child_hash = sha256hex(&format!("{clean_seed}|edge|{i}"));
        let child_seed = format!("sec-{}", &child_hash[..12]);
        let label_a = pick(&mut rng, TOPICS_A);
        let label_b = pick(&mut rng, TOPICS_B);
        let section_no = 1 + (rng.next_u64() % 19);
        links_html.push_str(&format!(
            "      <li><a href=\"{pfx}/labyrinth/{child_seed}\" rel=\"nofollow\">Section {section_no}.{i}: {label_a} ({label_b})</a></li>\n"
        ));
    }

    let meta_canary = canary_id
        .map(|c| format!("\n<meta name=\"generator-ref\" content=\"{c}\">"))
        .unwrap_or_default();
    let footer_ref = canary_id
        .map(|c| format!(" · Ref: {c}"))
        .unwrap_or_default();

    format!(
        r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="robots" content="noindex,nofollow">{meta_canary}
<title>{title}</title>
</head>
<body>
  <article data-gk-labyrinth-page="{clean_seed}">
    <h1>{title}</h1>
    <p><strong>Document ID:</strong> {doc_code} · <strong>Revision:</strong> {rev_major}.{rev_minor}{footer_ref}</p>
{paragraphs_html}
    <nav aria-label="Related Specifications">
      <h2>Cross-Referenced Appendices</h2>
      <ul>
{links_html}      </ul>
    </nav>
  </article>
</body>
</html>"#
    )
}

fn sanitize_seed(seed: &str) -> String {
    let s: String = seed
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
        .take(32)
        .collect();
    if s.is_empty() {
        "root".to_string()
    } else {
        s
    }
}

fn build_sentence(rng: &mut DetRng) -> String {
    let lead = pick(rng, LEADS);
    let subject = pick(rng, SUBJECTS);
    let verb = pick(rng, VERBS);
    let object = pick(rng, OBJECTS);
    let metric = 12 + (rng.next_u64() % 880);
    let unit = pick(rng, UNITS);
    let tail = pick(rng, TAILS);
    format!("{lead} {subject} {verb} {object} within {metric} {unit} {tail}.")
}

fn pick<'a>(rng: &mut DetRng, items: &'a [&'a str]) -> &'a str {
    let idx = (rng.next_u64() as usize) % items.len();
    items[idx]
}

/// Fast deterministic SplitMix64 PRNG seeded from SHA-256 of the labyrinth node seed.
struct DetRng {
    state: u64,
}

impl DetRng {
    fn from_seed(seed: &str) -> Self {
        let hex = sha256hex(seed);
        let state = u64::from_str_radix(&hex[..16], 16).unwrap_or(0x9e37_79b9_7f4a_7c15);
        Self { state }
    }

    fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
}

const TOPICS_A: &[&str] = &[
    "Asynchronous Consensus Telemetry",
    "Distributed State Reconciliation",
    "Adaptive Congestion Control",
    "Zero-Copy Buffer Partitioning",
    "Deterministic Replay Verification",
    "Hierarchical Cache Coherency",
    "Incremental Index Compaction",
    "Fault-Tolerant Frame Scheduling",
    "Probabilistic Quorum Routing",
    "Layered Epoch Checkpointing",
];

const TOPICS_B: &[&str] = &[
    "Edge Relay Clusters",
    "Multi-Region Ingestion Fabrics",
    "Stateless Gateway Pipelines",
    "Columnar Storage Shards",
    "High-Throughput Stream Brokers",
    "Federated Metadata Registries",
    "Low-Latency Mesh Topologies",
    "Replicated Log Partitions",
];

const LEADS: &[&str] = &[
    "Under nominal load,",
    "During epoch rollover,",
    "When partition skew exceeds threshold,",
    "Across federated ingress nodes,",
    "In strict serialization mode,",
    "Following checkpoint compaction,",
    "Prior to quorum commitment,",
    "Under sustained tail contention,",
];

const SUBJECTS: &[&str] = &[
    "the coordinator pipeline",
    "each ingress shard",
    "the adaptive scheduler",
    "the verification automaton",
    "the metadata ledger",
    "the secondary replica group",
    "the speculative ring buffer",
    "the compaction supervisor",
];

const VERBS: &[&str] = &[
    "reconciles",
    "normalizes",
    "attenuates",
    "rebalances",
    "validates",
    "coalesces",
    "partitions",
    "propagates",
];

const OBJECTS: &[&str] = &[
    "deferred frame descriptors",
    "monotone sequence watermarks",
    "ephemeral session digests",
    "bounded backpressure tokens",
    "out-of-order delta segments",
    "cross-zone vector clocks",
    "compacted manifest intervals",
    "speculative read checkpoints",
];

const UNITS: &[&str] = &[
    "microseconds",
    "frames",
    "epochs",
    "slots",
    "cycles",
    "quorum ticks",
];

const TAILS: &[&str] = &[
    "without violating linearizability invariants",
    "while preserving bounded tail latency",
    "subject to downstream flow-control credits",
    "before flushing uncommitted write-ahead pages",
    "under deterministic tie-breaking rules",
    "assuming symmetric link attenuation",
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn labyrinth_page_is_deterministic_and_links_forward() {
        let cfg = LabyrinthCfg::default();
        let p1 = render_page("/__ghp", "idx-1234567890ab", &cfg, Some("WM"), Some("gk-ref-abcdef012345"));
        let p2 = render_page("/__ghp", "idx-1234567890ab", &cfg, Some("WM"), Some("gk-ref-abcdef012345"));
        assert_eq!(p1, p2);
        assert!(p1.contains("noindex,nofollow"));
        assert!(p1.contains("/__ghp/labyrinth/sec-"));
        assert!(p1.contains("gk-ref-abcdef012345"));
        assert!(p1.contains("WM"));
    }

    #[test]
    fn different_seeds_produce_different_pages() {
        let cfg = LabyrinthCfg::default();
        let a = render_page("/__ghp", "node-a", &cfg, None, None);
        let b = render_page("/__ghp", "node-b", &cfg, None, None);
        assert_ne!(a, b);
    }
}
