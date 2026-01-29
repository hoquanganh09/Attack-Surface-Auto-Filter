package burp;

import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

public class Debouncer {
    private final ScheduledExecutorService scheduler;
    private final long delayMs;
    private final AtomicReference<ScheduledFuture<?>> pending = new AtomicReference<>();

    public Debouncer(long delayMs) {
        this.delayMs = delayMs;
        this.scheduler = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread t = new Thread(r, "asaf-debouncer");
            t.setDaemon(true);
            return t;
        });
    }

    public void call(Runnable task) {
        ScheduledFuture<?> previous = pending.getAndSet(
                scheduler.schedule(task, delayMs, TimeUnit.MILLISECONDS)
        );
        if (previous != null) {
            previous.cancel(false);
        }
    }

    public void shutdown() {
        scheduler.shutdownNow();
    }
}
