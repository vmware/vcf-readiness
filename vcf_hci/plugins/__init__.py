"""Optional appliance-tool adapters; discovery never imports dropped code."""

# VCF-R collects evidence without changing managed configuration or data.
# Authentication sessions and explicitly scoped diagnostic scratch have their
# own lifecycles and do not authorize managed writes.
#
# An operator-supplied plugin may change managed systems through its own
# reviewed runtime, transport, and explicitly invoked workflow. It must obtain
# separate operator authorization and scoped credentials, enforce a fixed set of
# operations and targets in its execution layer, and show exact effects for confirmation.
# At execution time it must revalidate target identity and preconditions, reject
# stale or reused approvals, and record outcomes including partial failures
# without logging secrets. VCF-R may consume the tool's inert evidence exports.
# Keep write commands, credentials, and approvals outside scanner transports,
# vault resolution, import handlers, and assessment workflows.
