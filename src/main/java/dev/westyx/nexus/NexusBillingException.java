package dev.westyx.nexus;

/**
 * Thrown when the server returns HTTP 402 Payment Required - the tenant has
 * at least one invoice overdue by more than 14 days. The background refresh
 * slows to one attempt every five minutes and reads keep serving the last
 * cached snapshot until a sync succeeds.
 *
 * <p>Inspect {@link NexusClient#isBillingOverdue()} to detect this state
 * (e.g. for an admin banner). The flag clears automatically when the next
 * sync succeeds.
 */
public final class NexusBillingException extends NexusException {

    public NexusBillingException() {
        super("Payment required - tenant has overdue invoices.");
    }
}
