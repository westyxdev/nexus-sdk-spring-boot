package dev.westyx.nexus.openfeature;

import dev.openfeature.sdk.ErrorCode;
import dev.openfeature.sdk.EvaluationContext;
import dev.openfeature.sdk.EventProvider;
import dev.openfeature.sdk.Hook;
import dev.openfeature.sdk.Metadata;
import dev.openfeature.sdk.MutableStructure;
import dev.openfeature.sdk.ProviderEvaluation;
import dev.openfeature.sdk.ProviderEventDetails;
import dev.openfeature.sdk.Reason;
import dev.openfeature.sdk.Value;
import dev.westyx.nexus.NexusAbAddonNotAvailableException;
import dev.westyx.nexus.NexusClient;
import dev.westyx.nexus.NexusEnvironmentDisabledException;
import dev.westyx.nexus.NexusException;
import dev.westyx.nexus.NexusLogger;
import dev.westyx.nexus.NexusServiceLockedException;
import dev.westyx.nexus.json.JsonValue;

import java.math.BigDecimal;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicReference;

/**
 * OpenFeature {@link EventProvider} backed by a Westyx Nexus {@link NexusClient}.
 *
 * <p>Emits {@code PROVIDER_CONFIGURATION_CHANGED}, invalidates the targeting memo,
 * and clears operational holds whenever the backing client receives a new sync snapshot.
 */
public final class NexusProvider extends EventProvider {

    /** The endpoint accepts at most 200 keys per request, so a larger flag set is split. */
    private static final int MAX_KEYS_PER_REQUEST = 200;

    /** Maximum decimal exponent/digits allowed before avoiding BigInteger expansion DoS. */
    private static final int MAX_BIG_INTEGER_DIGITS = 1000;

    private static final String REASON_STALE = "STALE";

    private final NexusClient client;
    private final NexusProviderOptions options;
    private final NexusLogger logger;
    private final TargetingMemo memo;
    private final AutoCloseable snapshotSubscription;

    /** {@link System#nanoTime()} deadline until which evaluate-ab is held; {@code null} when clear. */
    private final AtomicReference<Long> addonSuppressedUntil = new AtomicReference<>(null);
    private final AtomicReference<Long> environmentHeldUntil = new AtomicReference<>(null);
    private final AtomicReference<Long> serviceLockedHeldUntil = new AtomicReference<>(null);

    public NexusProvider(NexusClient client) {
        this(client, NexusProviderOptions.defaults());
    }

    public NexusProvider(NexusClient client, NexusProviderOptions options) {
        if (client == null) throw new IllegalArgumentException("client must not be null");
        if (options == null) throw new IllegalArgumentException("options must not be null");
        this.client = client;
        this.options = options;
        this.logger = containedLogger(options.logger() != null ? options.logger() : NexusLogger.NOOP);
        this.memo = new TargetingMemo(options.targetingTtl(), options.maxTargetingKeys());
        this.snapshotSubscription = client.onSnapshotChange(this::onSnapshotChanged);
    }

    private void onSnapshotChanged() {
        memo.invalidate();
        environmentHeldUntil.set(null);
        serviceLockedHeldUntil.set(null);
        emitProviderConfigurationChanged(ProviderEventDetails.builder().build());
    }

    @Override
    public void shutdown() {
        try {
            snapshotSubscription.close();
        } catch (Exception ex) {
            logger.debug("nexus: snapshot listener unsubscribe failed (" + ex.getClass().getSimpleName() + ")");
        }
        memo.invalidate();
    }

    @Override
    public Metadata getMetadata() {
        return () -> "Nexus";
    }

    @Override
    public List<Hook> getProviderHooks() {
        return List.of();
    }

    // -------------------------------------------------------------------------
    // Boolean - the only type with a per-user dimension
    // -------------------------------------------------------------------------

    @Override
    public ProviderEvaluation<Boolean> getBooleanEvaluation(
            String key, Boolean defaultValue, EvaluationContext ctx) {

        Optional<Boolean> snapshot = client.findFlag(key);
        if (snapshot.isEmpty()) {
            return flagNotFound(defaultValue, key);
        }
        boolean fromSnapshot = snapshot.get();

        String targetingKey = targetingKey(ctx);
        if (targetingKey == null) {
            return bool(fromSnapshot, Reason.STATIC.toString());
        }

        Map<String, String> attributes = attributes(ctx);

        Optional<Boolean> memoised = memo.get(targetingKey, attributes, key);
        if (memoised.isPresent()) {
            return bool(memoised.get(), Reason.CACHED.toString());
        }

        if (stillBefore(addonSuppressedUntil)) {
            return bool(fromSnapshot, Reason.STATIC.toString());
        }
        if (stillBefore(serviceLockedHeldUntil) || stillBefore(environmentHeldUntil)) {
            return bool(fromSnapshot, REASON_STALE);
        }

        List<String> keys = new ArrayList<>(client.getAllFlags().keySet());
        if (keys.isEmpty()) {
            return bool(fromSnapshot, Reason.STATIC.toString());
        }

        Map<String, Boolean> results;
        try {
            results = memo.fetchOnce(targetingKey, attributes, () -> evaluate(keys, targetingKey, attributes));
        } catch (NexusException e) {
            return handleTargetedError(key, fromSnapshot, e);
        }

        addonSuppressedUntil.set(null);
        environmentHeldUntil.set(null);
        serviceLockedHeldUntil.set(null);

        Boolean targeted = results.get(key);
        return bool(targeted != null ? targeted : fromSnapshot, Reason.TARGETING_MATCH.toString());
    }

    private ProviderEvaluation<Boolean> handleTargetedError(String key, boolean fromSnapshot, NexusException e) {
        long deadline = System.nanoTime() + options.addonSuppression().toNanos();
        if (e instanceof NexusAbAddonNotAvailableException) {
            addonSuppressedUntil.set(deadline);
            logger.debug("nexus: AB Testing add-on not available, serving flag '" + key
                    + "' from the snapshot for the next " + options.addonSuppression());
            return bool(fromSnapshot, Reason.STATIC.toString());
        }
        if (e instanceof NexusEnvironmentDisabledException) {
            if (environmentHeldUntil.getAndSet(deadline) == null) {
                logger.warn("nexus: the environment is switched off - targeted evaluations serve the "
                        + "snapshot as stale for the next " + options.addonSuppression());
            }
            return bool(fromSnapshot, REASON_STALE);
        }
        if (e instanceof NexusServiceLockedException) {
            if (serviceLockedHeldUntil.getAndSet(deadline) == null) {
                logger.warn("nexus: the service is locked (423) - targeted evaluations serve the snapshot as stale for the next "
                        + options.addonSuppression());
            }
            return bool(fromSnapshot, REASON_STALE);
        }
        logger.error("nexus: targeted evaluation of '" + key
                + "' failed, serving the snapshot as stale", e);
        return bool(fromSnapshot, REASON_STALE);
    }

    // -------------------------------------------------------------------------
    // String
    // -------------------------------------------------------------------------

    @Override
    public ProviderEvaluation<String> getStringEvaluation(
            String key, String defaultValue, EvaluationContext ctx) {
        Optional<JsonValue> node = client.getConfig(key);
        if (node.isEmpty()) {
            return flagNotFound(defaultValue, key);
        }
        JsonValue n = node.get();
        if (!n.isString()) {
            return typeMismatch(defaultValue, key, "string", n);
        }
        String v = n.asString();
        return ProviderEvaluation.<String>builder()
                .value(v)
                .reason(Reason.STATIC.toString())
                .variant(v)
                .build();
    }

    // -------------------------------------------------------------------------
    // Double
    // -------------------------------------------------------------------------

    @Override
    public ProviderEvaluation<Double> getDoubleEvaluation(
            String key, Double defaultValue, EvaluationContext ctx) {
        Optional<JsonValue> node = client.getConfig(key);
        if (node.isEmpty()) {
            return flagNotFound(defaultValue, key);
        }
        JsonValue n = node.get();
        if (!n.isNumber()) {
            return typeMismatch(defaultValue, key, "number", n);
        }
        double v = n.asDouble(defaultValue == null ? 0d : defaultValue);
        return ProviderEvaluation.<Double>builder()
                .value(v)
                .reason(Reason.STATIC.toString())
                .variant(String.valueOf(v))
                .build();
    }

    // -------------------------------------------------------------------------
    // Integer
    // -------------------------------------------------------------------------

    @Override
    public ProviderEvaluation<Integer> getIntegerEvaluation(
            String key, Integer defaultValue, EvaluationContext ctx) {
        Optional<JsonValue> node = client.getConfig(key);
        if (node.isEmpty()) {
            return flagNotFound(defaultValue, key);
        }
        JsonValue n = node.get();
        if (!n.isNumber()) {
            return typeMismatch(defaultValue, key, "integer", n);
        }
        BigDecimal number = n.numberValue();
        int v;
        try {
            v = number.intValueExact();
        } catch (ArithmeticException ex) {
            return typeMismatch(defaultValue, key, "integer", n);
        }
        return ProviderEvaluation.<Integer>builder()
                .value(v)
                .reason(Reason.STATIC.toString())
                .variant(String.valueOf(v))
                .build();
    }

    // -------------------------------------------------------------------------
    // Object
    // -------------------------------------------------------------------------

    @Override
    public ProviderEvaluation<Value> getObjectEvaluation(
            String key, Value defaultValue, EvaluationContext ctx) {
        Optional<JsonValue> node = client.getConfig(key);
        if (node.isEmpty()) {
            return flagNotFound(defaultValue, key);
        }
        return ProviderEvaluation.<Value>builder()
                .value(toValue(node.get()))
                .reason(Reason.STATIC.toString())
                .build();
    }

    // -------------------------------------------------------------------------
    // Internals
    // -------------------------------------------------------------------------

    private Map<String, Boolean> evaluate(List<String> keys, String targetingKey, Map<String, String> attributes) {
        Map<String, Boolean> merged = new LinkedHashMap<>();
        for (int from = 0; from < keys.size(); from += MAX_KEYS_PER_REQUEST) {
            List<String> chunk = keys.subList(from, Math.min(from + MAX_KEYS_PER_REQUEST, keys.size()));
            merged.putAll(client.evaluateAB(chunk, targetingKey, attributes));
        }
        return merged;
    }

    private static String targetingKey(EvaluationContext ctx) {
        if (ctx == null) {
            return null;
        }
        String key = ctx.getTargetingKey();
        return key == null || key.isBlank() ? null : key;
    }

    private Map<String, String> attributes(EvaluationContext ctx) {
        if (ctx == null) {
            return Map.of();
        }
        Map<String, String> out = new LinkedHashMap<>();
        for (Map.Entry<String, Value> e : ctx.asMap().entrySet()) {
            String name = e.getKey();
            if ("targetingKey".equals(name)) {
                continue;
            }
            Value value = e.getValue();
            if (value != null && value.isString()) {
                out.put(name, value.asString());
            } else {
                logger.debug("nexus: dropping non-string targeting attribute '" + name
                        + "' - cohort rules compare attribute values as strings");
            }
        }
        return out;
    }

    private static boolean stillBefore(AtomicReference<Long> until) {
        Long deadline = until.get();
        if (deadline == null) {
            return false;
        }
        if ((deadline - System.nanoTime()) > 0) {
            return true;
        }
        until.compareAndSet(deadline, null);
        return false;
    }

    private static NexusLogger containedLogger(NexusLogger delegate) {
        return new NexusLogger() {
            @Override public void debug(String message) { swallow(() -> delegate.debug(message)); }
            @Override public void info(String message) { swallow(() -> delegate.info(message)); }
            @Override public void warn(String message) { swallow(() -> delegate.warn(message)); }
            @Override public void error(String message, Throwable cause) { swallow(() -> delegate.error(message, cause)); }
        };
    }

    private static void swallow(Runnable call) {
        try {
            call.run();
        } catch (RuntimeException ignored) {
            // A broken logger must never abort flag evaluation.
        }
    }

    private static ProviderEvaluation<Boolean> bool(boolean value, String reason) {
        return ProviderEvaluation.<Boolean>builder()
                .value(value)
                .reason(reason)
                .variant(String.valueOf(value))
                .build();
    }

    static Value toValue(JsonValue n) {
        if (n.isString()) {
            return new Value(n.asString());
        }
        if (n.isBoolean()) {
            return new Value(n.asBoolean(false));
        }
        if (n.isNumber()) {
            return numberToValue(n.numberValue());
        }
        if (n.isObject()) {
            MutableStructure structure = new MutableStructure();
            for (Map.Entry<String, JsonValue> e : n.properties().entrySet()) {
                structure.add(e.getKey(), toValue(e.getValue()));
            }
            return new Value(structure);
        }
        if (n.isArray()) {
            List<Value> values = new ArrayList<>(n.size());
            for (JsonValue element : n.elements()) {
                values.add(toValue(element));
            }
            return new Value(Collections.unmodifiableList(values));
        }
        return new Value();
    }

    private static Value numberToValue(BigDecimal number) {
        try {
            return new Value(number.intValueExact());
        } catch (ArithmeticException ex) {
            BigDecimal normalized = number.stripTrailingZeros();
            if (normalized.scale() <= 0) {
                long estimatedDigits = (long) normalized.precision() - normalized.scale();
                if (estimatedDigits <= MAX_BIG_INTEGER_DIGITS) {
                    return new Value(normalized.toBigIntegerExact().toString());
                }
                // Guard against scientific-notation CPU/heap DoS (e.g. 1e10000000).
                return new Value(normalized.toString());
            }
            return new Value(number.doubleValue());
        }
    }

    private static <T> ProviderEvaluation<T> flagNotFound(T defaultValue, String key) {
        return ProviderEvaluation.<T>builder()
                .value(defaultValue)
                .reason(Reason.DEFAULT.toString())
                .errorCode(ErrorCode.FLAG_NOT_FOUND)
                .errorMessage("Flag '" + key + "' not found")
                .build();
    }

    private static <T> ProviderEvaluation<T> typeMismatch(T defaultValue, String key, String expected, JsonValue actual) {
        return ProviderEvaluation.<T>builder()
                .value(defaultValue)
                .reason(Reason.ERROR.toString())
                .errorCode(ErrorCode.TYPE_MISMATCH)
                .errorMessage("Config '" + key + "' is not a " + expected
                        + ", it is " + actual.kind().name().toLowerCase(Locale.ROOT))
                .build();
    }
}
