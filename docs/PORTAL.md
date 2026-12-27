# GatedAgent portal

Use the portal on your configured enclave hostname. Confirm the hostname and account before reviewing a request. Choose **Continue with SSO** if your enclave uses an identity provider. If you already have an active passkey, select your account and choose **Sign in with a passkey**. For first access, see [onboarding and recovery](ONBOARDING_AND_RECOVERY.md).

## Review a request

1. In **Approvals**, open **Needs review**. The inbox orders requests by decision deadline. On a phone, tap the request to expand it in place. On a larger screen, select it to see the details beside the queue.
2. Check the enclave, operation, target, parameters and stage. **Decide by** is the review deadline. **Public access ends** is a separate lease deadline. Times use your browser's local time zone.
3. Expand **Exact request and verification details** for the original parameters, action identifier, plan generation and available digests. Confirm the execution mode. A worker may still need to claim the request after approval. A remote enclave controls its own execution policy.
4. Choose **Approve with passkey** only for the intended change. Complete the fresh browser prompt. To reject the request, choose **Deny request** and confirm the plan ID. A tenant waiting on its primary enclave can **Withdraw request**.
5. Check **Waiting** for pending second approvals and decisions in transit. A locally queued decision awaits a hub. A submitted decision still needs confirmation from the originating enclave. If delivery status is unavailable, refresh and check the audit trail before retrying.
6. Check **Activity** for execution and terminal outcomes. Search by plan ID, action, target or enclave and filter by status. The portal includes active local work and up to 50 recent terminal local plans. The tracker includes pending escalations and up to 50 recent nonpending records.

The open portal refreshes every 15 seconds while visible. **Refresh** requests a new snapshot. A tracker warning means the remote view may be incomplete. The local queue remains available. When a selected request leaves the queue, select another request explicitly.

## Inspect and manage

- **Enclaves** is available on primary portals. Check heartbeat age, sequence and chain gaps independently. A recent heartbeat does not resolve a gap.
- **Audit log** searches the most recent 100 events per source. Select an event to inspect hashes and available author, signer and principal information. The local ledger and estate tracker are separate sources. Only the tracker reports chain verification status. This recent view is not a complete audit export.
- **Passkeys** shows enrollment and activation guidance for your account. Expand a device to inspect its ID and registration details. Verify a pending device with its owner before activation. Keep a backup before revoking a passkey.
- **Settings** shows account and deployment metadata. Theme and queue density are browser preferences. The portal stores only these preferences in local storage.

## Development checks

The portal uses the packaged HTML, CSS and JavaScript under `src/enclave_approval/static`. There is no front-end build step. Run the Python tests and public hygiene check from [CONTRIBUTING.md](../CONTRIBUTING.md).

For the offline browser suite, use Node with the Playwright package and its Chromium browser installed. Run `node tests/portal_browser.cjs` from the repository root. Optionally set `CHROME` to the path of a compatible Chromium executable. The tests intercept all requests, use synthetic fixtures and simulate the authenticator. They check both layouts, action separation, keyboard focus, refreshes, role changes, session transitions and request payloads. They do not exercise a physical passkey, real identity provider or deployed hub.
