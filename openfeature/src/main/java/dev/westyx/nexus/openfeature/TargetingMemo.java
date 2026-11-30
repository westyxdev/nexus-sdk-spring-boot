package dev.westyx.nexus.openfeature;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.Supplier;

/**
 * Holds one evaluate-ab response per {@code (targetingKey, canonicalised attributes)}
 * for the configured TTL, with O(1) bounded LRU eviction, capped in-flight coalescing,
 * wraparound-safe {@code nanoTime} expiry, and generation-tagged snapshot invalidation.
 */
final class TargetingMemo {

    private static final int MAX_RAW_KEY_LENGTH = 512;

    private record MemoEntry(Map<String, Boolean> results, long expiresAtNanos) {
        boolean isLive(long nowNanos) {
            return (expiresAtNanos - nowNanos) > 0;
        }
    }

    private static final class BoundedLruMap extends LinkedHashMap<String, MemoEntry> {
        private static final long serialVersionUID = 1L;
        private final int maxKeys;

        BoundedLruMap(int maxKeys) {
            super(Math.min(maxKeys, 64), 0.75f, true);
            this.maxKeys = maxKeys;
        }

        @Override
        protected boolean removeEldestEntry(Map.Entry<String, MemoEntry> eldest) {
            return super.size() > maxKeys;
        }

        @Override
        public boolean equals(Object o) {
            return o instanceof BoundedLruMap other && maxKeys == other.maxKeys && super.equals(o);
        }

        @Override
        public int hashCode() {
            return 31 * super.hashCode() + maxKeys;
        }
    }

    private final long ttlNanos;
    private final int maxInFlight;

    private final ReentrantLock cacheLock = new ReentrantLock();
    private final BoundedLruMap entries;
    private final ConcurrentHashMap<String, CompletableFuture<Map<String, Boolean>>> inFlight =
            new ConcurrentHashMap<>();
    private final AtomicLong generation = new AtomicLong(0);

    TargetingMemo(Duration ttl, int maxKeys) {
        this.ttlNanos = ttl.toNanos();
        this.maxInFlight = Math.max(maxKeys, 1024);
        this.entries = new BoundedLruMap(maxKeys);
    }

    /** Deterministic cache key over (targetingKey, sorted length-prefixed attributes). */
    static String cacheKey(String targetingKey, Map<String, String> attributes) {
        if (attributes == null || attributes.isEmpty()) {
            return encodeOrHash(targetingKey.length() + ":" + targetingKey);
        }
        List<String> keys = new ArrayList<>(attributes.keySet());
        keys.sort(null);
        StringBuilder sb = new StringBuilder();
        sb.append(targetingKey.length()).append(':').append(targetingKey);
        for (String k : keys) {
            String v = attributes.get(k);
            if (v == null) continue;
            sb.append('|').append(k.length()).append(':').append(k)
                    .append('=').append(v.length()).append(':').append(v);
        }
        return encodeOrHash(sb.toString());
    }

    private static String encodeOrHash(String raw) {
        if (raw.length() <= MAX_RAW_KEY_LENGTH) {
            return raw;
        }
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            return "sha256:" + HexFormat.of().formatHex(md.digest(raw.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA-256 not available", ex);
        }
    }

    Optional<Boolean> get(String targetingKey, Map<String, String> attributes, String flagKey) {
        String key = cacheKey(targetingKey, attributes);
        cacheLock.lock();
        try {
            MemoEntry entry = entries.get(key);
            if (entry == null) {
                return Optional.empty();
            }
            if (!entry.isLive(System.nanoTime())) {
                entries.remove(key);
                return Optional.empty();
            }
            return Optional.ofNullable(entry.results().get(flagKey));
        } finally {
            cacheLock.unlock();
        }
    }

    /** Backward-compatible overload for attribute-less tests. */
    Optional<Boolean> get(String targetingKey, String flagKey) {
        return get(targetingKey, Map.of(), flagKey);
    }

    Map<String, Boolean> fetchOnce(String targetingKey, Map<String, String> attributes,
                                   Supplier<Map<String, Boolean>> fetch) {
        String key = cacheKey(targetingKey, attributes);
        long startGen = generation.get();

        // Check if already in-flight first so existing keys still coalesce even at cap.
        CompletableFuture<Map<String, Boolean>> existing = inFlight.get(key);
        if (existing != null) {
            return join(existing);
        }
        if (inFlight.size() >= maxInFlight) {
            Map<String, Boolean> results = fetch.get();
            if (generation.get() == startGen) {
                putKey(key, results);
            }
            return results;
        }

        CompletableFuture<Map<String, Boolean>> mine = new CompletableFuture<>();
        CompletableFuture<Map<String, Boolean>> winner = inFlight.putIfAbsent(key, mine);
        if (winner != null) {
            return join(winner);
        }

        try {
            Map<String, Boolean> results = fetch.get();
            // Discard stale pre-invalidation results so they do not repopulate the cache.
            if (generation.get() == startGen) {
                putKey(key, results);
            }
            mine.complete(results);
            return results;
        } catch (RuntimeException e) {
            mine.completeExceptionally(e);
            throw e;
        } finally {
            inFlight.remove(key, mine);
            mine.completeExceptionally(new IllegalStateException("targeting fetch did not complete"));
        }
    }

    /** Backward-compatible overload for attribute-less tests. */
    Map<String, Boolean> fetchOnce(String targetingKey, Supplier<Map<String, Boolean>> fetch) {
        return fetchOnce(targetingKey, Map.of(), fetch);
    }

    /** Clears all cached entries and advances the generation so in-flight fetches are discarded. */
    void invalidate() {
        generation.incrementAndGet();
        cacheLock.lock();
        try {
            entries.clear();
        } finally {
            cacheLock.unlock();
        }
    }

    private static Map<String, Boolean> join(CompletableFuture<Map<String, Boolean>> winner) {
        try {
            return winner.join();
        } catch (CompletionException e) {
            Throwable cause = e.getCause();
            if (cause instanceof RuntimeException re) {
                throw re;
            }
            if (cause instanceof Error err) {
                throw err;
            }
            throw e;
        }
    }

    void put(String targetingKey, Map<String, Boolean> results) {
        putKey(cacheKey(targetingKey, Map.of()), results);
    }

    private void putKey(String key, Map<String, Boolean> results) {
        MemoEntry entry = new MemoEntry(Map.copyOf(results), System.nanoTime() + ttlNanos);
        cacheLock.lock();
        try {
            entries.put(key, entry);
        } finally {
            cacheLock.unlock();
        }
    }

    int size() {
        cacheLock.lock();
        try {
            return entries.size();
        } finally {
            cacheLock.unlock();
        }
    }
}
