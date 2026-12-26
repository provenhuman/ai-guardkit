package dev.provenhuman.guardkit;

import java.util.Optional;

/**
 * Thread-scoped holder for the current request's {@link GuardContext}.
 * Always use {@link #openScope(GuardContext)} with try-with-resources to guarantee cleanup
 * across pooled servlet threads.
 */
public final class GuardContextHolder {

    private static final ThreadLocal<GuardContext> CURRENT = new ThreadLocal<>();

    private GuardContextHolder() {
    }

    public static Optional<GuardContext> current() {
        return Optional.ofNullable(CURRENT.get());
    }

    public static Scope openScope(GuardContext context) {
        GuardContext previous = CURRENT.get();
        if (context == null) {
            CURRENT.remove();
        } else {
            CURRENT.set(context);
        }
        return new Scope(previous);
    }

    public static void clear() {
        CURRENT.remove();
    }

    public static final class Scope implements AutoCloseable {
        private final GuardContext previous;
        private boolean closed;

        private Scope(GuardContext previous) {
            this.previous = previous;
        }

        @Override
        public void close() {
            if (closed) {
                return;
            }
            closed = true;
            if (previous == null) {
                CURRENT.remove();
            } else {
                CURRENT.set(previous);
            }
        }
    }
}
