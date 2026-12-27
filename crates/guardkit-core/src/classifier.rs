//! Optional local behavioral classifier (`--features ml-classifier`).
//!
//! Zero-dependency, deterministic `f32` inference supporting both logistic regression and
//! 2-layer MLP models exported as JSON from Python / scikit-learn / PyTorch.
//!
//! Safety & methodological invariants:
//! - Missing / unobserved channels are represented as `None` (separate observation count & mask)
//!   and NEVER coerced to `0.0` as if they were benign measurements.
//! - When fewer than `min_observed_features` are available, inference returns
//!   `ClassifierOutcome::InsufficientFeatures` and emits `classifier_insufficient_features`
//!   in `Verdict.unknowns` WITHOUT increasing the risk score.
//! - Score contribution is strictly bounded by `max_weight` (default 25) so the classifier
//!   complements — rather than unilaterally overrides — deterministic perimeter signals.

use serde::{Deserialize, Serialize};

/// Configuration for the optional local behavioral classifier.
/// Kept in `Config` unconditionally so configs remain forward/backward compatible even when
/// compiled without `--features ml-classifier`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct ClassifierCfg {
    pub enabled: bool,
    /// Optional path to a JSON weight file (`BehavioralModel`). When `None`, uses the built-in
    /// conservative calibrated baseline weights (when compiled with `--features ml-classifier`).
    pub model_path: Option<String>,
    /// Minimum number of genuinely observed features required before emitting a risk score
    /// (default: 3). Prevents missing telemetry from biasing classification.
    pub min_observed_features: usize,
    /// Probability threshold in `(0.0, 1.0)` above which `ml_behavioral_score` fires (default: 0.75).
    pub threshold: f32,
    /// Maximum risk-score weight added when `p_automated >= threshold` (clamped to `0..=50`, default: 25).
    pub max_weight: u32,
}

impl Default for ClassifierCfg {
    fn default() -> Self {
        Self {
            enabled: false,
            model_path: None,
            min_observed_features: 3,
            threshold: 0.75,
            max_weight: 25,
        }
    }
}

/// Number of canonical behavioral features (each represented as `(value, observed_flag)` -> 16 inputs).
pub const FEATURE_COUNT: usize = 8;
pub const INPUT_DIM: usize = FEATURE_COUNT * 2;

/// Observed behavioral features with explicit missingness (`None` = channel unobserved).
#[derive(Clone, Debug, Default)]
pub struct BehavioralFeatures {
    /// `Some(1.0)` if TLS ClientHello failed browser JA4 check, `Some(0.0)` if browser TLS, `None` if HTTP/unterminated.
    pub tls_non_browser: Option<f32>,
    /// `Some(1.0)` if automated UA pattern matched, `Some(0.0)` otherwise.
    pub ua_automated: Option<f32>,
    /// `Some(1.0)` if `Accept-Language` missing, `Some(0.0)` if present.
    pub missing_accept_lang: Option<f32>,
    /// `Some(1.0)` if `Sec-Fetch-*` missing on GET, `Some(0.0)` if present.
    pub missing_sec_fetch: Option<f32>,
    /// `Some(1.0 - min(cv, 1.0))` when >=6 verified-session timing deltas exist; `None` otherwise.
    pub timing_regularity: Option<f32>,
    /// `Some(min(unique_pages / max_pages, 1.0))` on verified sessions; `None` on unverified IP sessions.
    pub nav_velocity_ratio: Option<f32>,
    /// `Some(1.0)` if verified-session JS beacon observed automation traits, `Some(0.0)` if benign JS measured, `None` if JS unobserved.
    pub js_automated: Option<f32>,
    /// `Some(1.0)` if two-channel clock/rAF contradiction observed, `Some(0.0)` if JS measured cleanly, `None` if JS unobserved.
    pub js_clock_skew: Option<f32>,
}

impl BehavioralFeatures {
    pub fn observed_count(&self) -> usize {
        [
            self.tls_non_browser,
            self.ua_automated,
            self.missing_accept_lang,
            self.missing_sec_fetch,
            self.timing_regularity,
            self.nav_velocity_ratio,
            self.js_automated,
            self.js_clock_skew,
        ]
        .into_iter()
        .filter(Option::is_some)
        .count()
    }

    /// Encode into a 16-element `(value, observed_mask)` vector so models distinguish
    /// missing (`(0.0, 0.0)`) from observed zero (`(0.0, 1.0)`).
    pub fn to_input_vec(&self) -> [f32; INPUT_DIM] {
        let slots = [
            self.tls_non_browser,
            self.ua_automated,
            self.missing_accept_lang,
            self.missing_sec_fetch,
            self.timing_regularity,
            self.nav_velocity_ratio,
            self.js_automated,
            self.js_clock_skew,
        ];
        let mut out = [0.0f32; INPUT_DIM];
        for (i, slot) in slots.into_iter().enumerate() {
            if let Some(v) = slot {
                out[i * 2] = if v.is_finite() { v.clamp(0.0, 1.0) } else { 0.0 };
                out[i * 2 + 1] = 1.0;
            }
        }
        out
    }
}

#[cfg(feature = "ml-classifier")]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum BehavioralModel {
    /// Calibrated linear / logistic model: `sigmoid(dot(weights, x) + bias)`.
    Logistic {
        weights: Vec<f32>,
        bias: f32,
    },
    /// Compact 2-layer MLP: `sigmoid(w2 * activation(W1 * x + b1) + b2)`.
    Mlp {
        hidden_dim: usize,
        /// Row-major `[hidden_dim * INPUT_DIM]`.
        w1: Vec<f32>,
        b1: Vec<f32>,
        /// Length `hidden_dim`.
        w2: Vec<f32>,
        b2: f32,
        /// `"relu"` or `"tanh"` (default: `"tanh"`).
        #[serde(default = "default_act")]
        activation: String,
    },
}

#[cfg(feature = "ml-classifier")]
fn default_act() -> String {
    "tanh".into()
}

#[cfg(feature = "ml-classifier")]
#[derive(Clone, Debug, PartialEq)]
pub enum ClassifierOutcome {
    /// Too few genuinely observed channels; do NOT increase risk score.
    InsufficientFeatures { observed: usize, required: usize },
    /// Evaluated probability `p_automated` and bounded weight contribution (`0..=max_weight`).
    Scored { probability: f32, weight: u32 },
}

#[cfg(feature = "ml-classifier")]
fn sigmoid(z: f32) -> f32 {
    if z >= 20.0 {
        1.0
    } else if z <= -20.0 {
        0.0
    } else {
        1.0 / (1.0 + (-z).exp())
    }
}

#[cfg(feature = "ml-classifier")]
impl BehavioralModel {
    /// Conservative built-in calibrated logistic baseline (never penalizes missing features).
    pub fn builtin_default() -> Self {
        // Pairs: (value_weight, observed_mask_weight) for each of the 8 features.
        // Observed-mask weights are 0.0 so unobserved channels never shift the logit.
        Self::Logistic {
            weights: vec![
                1.4, 0.0, // tls_non_browser
                1.6, 0.0, // ua_automated
                0.8, 0.0, // missing_accept_lang
                0.9, 0.0, // missing_sec_fetch
                1.2, 0.0, // timing_regularity
                1.5, 0.0, // nav_velocity_ratio
                2.8, 0.0, // js_automated
                1.8, 0.0, // js_clock_skew
            ],
            bias: -2.2,
        }
    }

    pub fn validate(&self) -> Result<(), &'static str> {
        match self {
            Self::Logistic { weights, bias } => {
                if weights.len() != INPUT_DIM {
                    return Err("logistic weights length mismatch");
                }
                if !bias.is_finite() || weights.iter().any(|w| !w.is_finite()) {
                    return Err("non-finite logistic weights");
                }
                Ok(())
            }
            Self::Mlp {
                hidden_dim,
                w1,
                b1,
                w2,
                b2,
                ..
            } => {
                if *hidden_dim == 0 || *hidden_dim > 128 {
                    return Err("mlp hidden_dim out of range 1..=128");
                }
                if w1.len() != hidden_dim * INPUT_DIM || b1.len() != *hidden_dim || w2.len() != *hidden_dim {
                    return Err("mlp weight dimensions mismatch");
                }
                if !b2.is_finite()
                    || w1.iter().any(|x| !x.is_finite())
                    || b1.iter().any(|x| !x.is_finite())
                    || w2.iter().any(|x| !x.is_finite())
                {
                    return Err("non-finite mlp weights");
                }
                Ok(())
            }
        }
    }

    pub fn predict_proba(&self, features: &BehavioralFeatures) -> f32 {
        let x = features.to_input_vec();
        match self {
            Self::Logistic { weights, bias } => {
                let mut z = *bias;
                for (w, v) in weights.iter().zip(x.iter()) {
                    z += w * v;
                }
                sigmoid(z)
            }
            Self::Mlp {
                hidden_dim,
                w1,
                b1,
                w2,
                b2,
                activation,
            } => {
                let use_relu = activation.eq_ignore_ascii_case("relu");
                let mut out_z = *b2;
                for h in 0..*hidden_dim {
                    let row = &w1[h * INPUT_DIM..(h + 1) * INPUT_DIM];
                    let mut acc = b1[h];
                    for (w, v) in row.iter().zip(x.iter()) {
                        acc += w * v;
                    }
                    let act = if use_relu { acc.max(0.0) } else { acc.tanh() };
                    out_z += w2[h] * act;
                }
                sigmoid(out_z)
            }
        }
    }

    pub fn evaluate(&self, features: &BehavioralFeatures, cfg: &ClassifierCfg) -> ClassifierOutcome {
        let obs = features.observed_count();
        let req = cfg.min_observed_features.clamp(1, FEATURE_COUNT);
        if obs < req {
            return ClassifierOutcome::InsufficientFeatures {
                observed: obs,
                required: req,
            };
        }
        let p = self.predict_proba(features);
        let th = cfg.threshold.clamp(0.05, 0.99);
        let cap = cfg.max_weight.min(50);
        let weight = if p >= th && cap > 0 {
            let scaled = ((p - th) / (1.0 - th)).clamp(0.0, 1.0);
            ((cap as f32) * (0.5 + 0.5 * scaled)).round() as u32
        } else {
            0
        };
        ClassifierOutcome::Scored {
            probability: p,
            weight: weight.min(cap),
        }
    }
}

#[cfg(all(test, feature = "ml-classifier"))]
mod tests {
    use super::*;

    #[test]
    fn logistic_and_mlp_models_respect_missingness_and_bounds() {
        let model = BehavioralModel::builtin_default();
        assert!(model.validate().is_ok());

        let cfg = ClassifierCfg {
            enabled: true,
            min_observed_features: 3,
            threshold: 0.75,
            max_weight: 25,
            ..Default::default()
        };

        // 1) Fewer than min_observed_features -> InsufficientFeatures (no score escalation)
        let sparse = BehavioralFeatures {
            ua_automated: Some(1.0),
            ..Default::default()
        };
        assert_eq!(
            model.evaluate(&sparse, &cfg),
            ClassifierOutcome::InsufficientFeatures {
                observed: 1,
                required: 3
            }
        );

        // 2) Benign observed browser -> low probability, weight=0
        let benign = BehavioralFeatures {
            tls_non_browser: Some(0.0),
            ua_automated: Some(0.0),
            missing_accept_lang: Some(0.0),
            missing_sec_fetch: Some(0.0),
            js_automated: Some(0.0),
            ..Default::default()
        };
        match model.evaluate(&benign, &cfg) {
            ClassifierOutcome::Scored { probability, weight } => {
                assert!(probability < 0.2, "expected low probability, got {probability}");
                assert_eq!(weight, 0);
            }
            other => panic!("unexpected {other:?}"),
        }

        // 3) Automated multi-signal profile -> high probability, bounded weight <= 25
        let bot = BehavioralFeatures {
            tls_non_browser: Some(1.0),
            ua_automated: Some(1.0),
            missing_accept_lang: Some(1.0),
            missing_sec_fetch: Some(1.0),
            js_automated: Some(1.0),
            ..Default::default()
        };
        match model.evaluate(&bot, &cfg) {
            ClassifierOutcome::Scored { probability, weight } => {
                assert!(probability > 0.9, "expected high probability, got {probability}");
                assert!((12..=25).contains(&weight));
            }
            other => panic!("unexpected {other:?}"),
        }

        // 4) Custom 2-layer MLP JSON roundtrip & NaN validation
        let mlp = BehavioralModel::Mlp {
            hidden_dim: 2,
            w1: vec![0.5; 2 * INPUT_DIM],
            b1: vec![-1.0, -1.0],
            w2: vec![2.0, 2.0],
            b2: -0.5,
            activation: "relu".into(),
        };
        assert!(mlp.validate().is_ok());
        let json = serde_json::to_string(&mlp).unwrap();
        let loaded: BehavioralModel = serde_json::from_str(&json).unwrap();
        assert!(loaded.predict_proba(&bot) > loaded.predict_proba(&benign));

        let bad_mlp = BehavioralModel::Mlp {
            hidden_dim: 2,
            w1: vec![f32::NAN; 2 * INPUT_DIM],
            b1: vec![0.0, 0.0],
            w2: vec![1.0, 1.0],
            b2: 0.0,
            activation: "tanh".into(),
        };
        assert!(bad_mlp.validate().is_err());
    }
}
