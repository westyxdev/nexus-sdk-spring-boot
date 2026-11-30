package dev.westyx.nexus;

import dev.westyx.nexus.json.NexusJsonCodec;

import java.util.Objects;

/**
 * What a credential source is handed when it produces a token-exchange credential.
 *
 * <p>A class rather than a record on purpose: a record's canonical constructor
 * is public API and cannot gain a component without breaking every caller, and
 * this type is expected to grow.
 */
public final class ExchangeContext {

    private final String serverId;
    private final String audience;
    private final NexusJsonCodec json;

    private ExchangeContext(Builder builder) {
        this.serverId = Objects.requireNonNull(builder.serverId, "serverId is required");
        this.audience = Objects.requireNonNull(builder.audience, "audience is required");
        this.json = Objects.requireNonNull(builder.json, "json is required");
    }

    /**
     * The authority this client's own requests carry in their {@code Host}
     * header - the host, plus a port only when it is not the scheme's default.
     * A credential that must be valid for one deployment only binds itself to
     * this; the {@code aws_iam} source signs it into {@code X-Nexus-Server-ID},
     * which the server compares against the header it received.
     */
    public String serverId() {
        return serverId;
    }

    /** The resolved audience: the configured one, or {@link WIFConfig#DEFAULT_AUDIENCE}. */
    public String audience() {
        return audience;
    }

    /** The client's JSON codec, for a credential source that has JSON of its own to read. */
    public NexusJsonCodec json() {
        return json;
    }

    public static Builder builder() {
        return new Builder();
    }

    /** Consumers need this to unit-test their own {@link ExchangePayloadSource}. */
    public static final class Builder {
        private String serverId;
        private String audience = WIFConfig.DEFAULT_AUDIENCE;
        private NexusJsonCodec json;

        public Builder serverId(String serverId) { this.serverId = serverId; return this; }
        public Builder audience(String audience) { this.audience = audience; return this; }
        public Builder json(NexusJsonCodec json) { this.json = json; return this; }

        public ExchangeContext build() { return new ExchangeContext(this); }
    }
}
