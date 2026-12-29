# Strix Governance Review

Three advisory SGRF v1 skills for developers and technical reviewers: `runtime-governance-review` for a system, `govern-pr` for a diff, and `release-readiness` for a release candidate. The skills assess the evidence you provide or authorize Claude to read. They produce review findings and recommendations. This bundle contains Markdown guidance, with no scripts, hooks, MCP servers, or runtime enforcement.

## Examples

- System review: “Use runtime-governance-review on this example. An agent proposes deleting a customer account. A human approves the exact account ID, and the application checks approval before deletion. No signed record was provided. Identify the evidence gaps.”
- Change review: “Use govern-pr to review this proposed change. The refund handler now reads the current amount before checking an approval tied to the old amount. Explain what the reviewer needs to confirm before merging.”
- Release review: “Use release-readiness for this example. A release adds a send-email action, with a rollout flag and a rollback plan. The release has an approval ticket but no tool-call evidence. What would you check before shipping?”

No Strix account or test service is required for these examples. If evidence is missing, give the skill a redacted excerpt or describe the relevant action and approval flow.

## Privacy

These Markdown skills guide Claude to review evidence you provide or authorize it to read. Review context may include names or emails in that evidence. The bundle has no Strix service connection, telemetry, or storage, and it does not send review content to Strix. Claude processes review context under the terms and settings of your Claude account. Use synthetic or redacted evidence when practical. The [Strix platform privacy policy](https://www.strixgov.com/privacy) applies when you separately visit or use Strix services. For privacy or security questions, contact admin@strixgov.com.
