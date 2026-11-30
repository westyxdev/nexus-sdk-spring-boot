package dev.westyx.nexus;

import software.amazon.awssdk.auth.credentials.AwsCredentials;
import software.amazon.awssdk.auth.credentials.AwsCredentialsProvider;
import software.amazon.awssdk.auth.credentials.DefaultCredentialsProvider;
import software.amazon.awssdk.auth.signer.Aws4Signer;
import software.amazon.awssdk.auth.signer.params.Aws4SignerParams;
import software.amazon.awssdk.http.SdkHttpFullRequest;
import software.amazon.awssdk.http.SdkHttpMethod;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.regions.providers.DefaultAwsRegionProviderChain;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * The {@code aws_iam} exchange-payload source: builds and SigV4-signs an STS
 * {@code GetCallerIdentity} request with the workload's IAM credentials but
 * <strong>never sends it to AWS</strong>.
 *
 * <p>This class references AWS SDK for Java v2 types directly. It must only be
 * loaded once the optional dependency has been confirmed present - see
 * {@code WIFTokenSources#requireAwsSdkPresent()}.
 */
final class WIFAwsIamSource implements ExchangePayloadSource, AutoCloseable {

    static final String SERVER_ID_HEADER = "X-Nexus-Server-ID";
    static final String STS_BODY = "Action=GetCallerIdentity&Version=2011-06-15";
    private static final String STS_SERVICE = "sts";
    private static final String CONTENT_TYPE = "application/x-www-form-urlencoded";
    private static final Pattern AWS_REGION_PATTERN = Pattern.compile("^[a-z]{2}-[a-z]{1,20}(?:-[a-z]{1,20})?-\\d{1,2}$");

    private final AwsCredentialsProvider credentialsProvider;
    private final boolean ownsCredentialsProvider;
    private final Region region;
    private final String serverId;
    private final Clock clock;

    private WIFAwsIamSource(AwsCredentialsProvider credentialsProvider, boolean ownsCredentialsProvider,
                           Region region, String serverId, Clock clock) {
        this.credentialsProvider = credentialsProvider;
        this.ownsCredentialsProvider = ownsCredentialsProvider;
        this.region = region;
        this.serverId = serverId;
        this.clock = clock;
    }

    /**
     * Builds the production source: resolves the AWS credential provider once
     * and the region via {@code cfg.awsRegion()} -> AWS default region chain
     * (which includes EC2 IMDS fallback).
     */
    static WIFAwsIamSource create(WIFConfig cfg, String baseHost) {
        String serverId = baseHost == null ? "" : baseHost.strip();
        if (serverId.isEmpty()) {
            throw new NexusWIFNotConfiguredException(
                    "the aws_iam provider could not derive the server-id from the base URL host");
        }

        Region region = resolveRegion(cfg);
        AwsCredentialsProvider credentials = DefaultCredentialsProvider.builder().build();
        return new WIFAwsIamSource(credentials, true, region, serverId, Clock.systemUTC());
    }

    /**
     * Test-only factory: injects a fixed credential provider, region, and clock
     * so the SigV4 output is deterministic (known-answer vectors).
     */
    static WIFAwsIamSource forTest(AwsCredentialsProvider credentials, Region region,
                                   String baseHost, Clock clock) {
        return new WIFAwsIamSource(credentials, false, region, baseHost.strip(), clock);
    }

    private static Region resolveRegion(WIFConfig cfg) {
        String configured = cfg.awsRegion() == null ? "" : cfg.awsRegion().strip();
        if (!configured.isEmpty()) {
            if (!AWS_REGION_PATTERN.matcher(configured).matches()) {
                throw new NexusConfigException("awsRegion",
                        "invalid AWS region format for aws_iam (expected e.g. eu-central-1)");
            }
            return Region.of(configured);
        }
        // DefaultAwsRegionProviderChain already covers env, shared config, and EC2 IMDS.
        try {
            Region resolved = DefaultAwsRegionProviderChain.builder().build().getRegion();
            if (resolved == null || !AWS_REGION_PATTERN.matcher(resolved.id()).matches()) {
                throw new NexusWIFNotConfiguredException(
                        "resolved AWS region is invalid for aws_iam");
            }
            return resolved;
        } catch (NexusWIFNotConfiguredException ex) {
            throw ex;
        } catch (RuntimeException ex) {
            throw new NexusWIFNotConfiguredException(
                    "no AWS region configured for aws_iam - set WIFConfig.awsRegion "
                            + "(or nexus.wif.aws-region) or the standard AWS region "
                            + "configuration (AWS_REGION / AWS_DEFAULT_REGION)");
        }
    }

    @Override
    public ExchangeCredential resolveCredential(ExchangeContext context) {
        AwsCredentials resolved;
        try {
            resolved = credentialsProvider.resolveCredentials();
        } catch (RuntimeException ex) {
            // Never embed the exception message verbatim - it may reference
            // credential material. Report the class only.
            throw new NexusWIFNotConfiguredException(
                    "resolving AWS credentials failed (" + ex.getClass().getSimpleName() + ")");
        }
        if (resolved == null) {
            throw new NexusWIFNotConfiguredException("no AWS credentials available for aws_iam");
        }

        String host = "sts." + region.id() + ".amazonaws.com";

        SdkHttpFullRequest unsigned = SdkHttpFullRequest.builder()
                .method(SdkHttpMethod.POST)
                .uri(URI.create("https://" + host + "/"))
                .putHeader("Content-Type", CONTENT_TYPE)
                .putHeader(SERVER_ID_HEADER, serverId)
                .contentStreamProvider(() ->
                        new java.io.ByteArrayInputStream(STS_BODY.getBytes(StandardCharsets.UTF_8)))
                .build();

        Aws4SignerParams params = Aws4SignerParams.builder()
                .awsCredentials(resolved)
                .signingName(STS_SERVICE)
                .signingRegion(region)
                .signingClockOverride(clock)
                .build();

        SdkHttpFullRequest signed;
        try {
            signed = Aws4Signer.create().sign(unsigned, params);
        } catch (RuntimeException ex) {
            throw new NexusWIFTokenExchangeFailedException(
                    "signing the STS request failed (" + ex.getClass().getSimpleName() + ")");
        }

        Map<String, String> headers = new LinkedHashMap<>();
        for (Map.Entry<String, List<String>> e : signed.headers().entrySet()) {
            List<String> values = e.getValue();
            if (values != null && !values.isEmpty()) {
                headers.put(e.getKey(), values.get(0));
            }
        }
        if (!headers.containsKey("Host") && !headers.containsKey("host")) {
            headers.put("Host", host);
        }

        return ExchangeCredential.awsIam(headers, STS_BODY);
    }

    @Override
    public void close() {
        if (ownsCredentialsProvider && credentialsProvider instanceof software.amazon.awssdk.utils.SdkAutoCloseable closeable) {
            closeable.close();
        }
    }
}
