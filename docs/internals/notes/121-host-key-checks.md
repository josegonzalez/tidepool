# #121 Gateway host key checks for hosts

## What the PRD said

§7.11.7 said an agent-enrolled host's keys are pinned as its agent reports them, that an agentless host's key is pasted or accepted on first use, and that a key that doesn't match blocks the host until an admin accepts it or deregisters the host. It didn't say what happens when a host reports a key that another machine has. §7.11.2 put every registered host before the servers shared with the caller, whoever enrolled the host.

## What was done

A certificate for a registered host names only the login, so someone who is root on one host and has an account on another could report the other's key and relay their tunnel there. A host's reported keys are therefore compared with every key known for another machine. A deregistered host's keys count by the same rules, but only when a key is first pinned, so that deregistering a host never takes another's pin. A key an admin accepted or pasted stays with its host, an admin-enrolled host takes a key from one another user enrolled, and any other two hosts both wait for an admin. One known key holds back everything the host reports. Hosts that wait lose their open connections. The same comparison runs when a key becomes known later, because a host presented it or an admin pasted it.

Accepting names all the fingerprints it pins, and confirms the exact machines that have one of them by a code, a digest of which machine has which key, so a page with many machines stays small. Pasting a shared key needs the same code. Accepting makes the other hosts' pinned copies an admin's decision too, while a pasted key takes the key from hosts that only their agents vouch for. An admin can also accept keys already pinned on an agent's word, which keeps other hosts' reports from holding them. An admin's confirmation that a host may be closed (§7.35.4) accepts its reported keys as well, with the same check of what the admin saw. Hosts confirmed in advance with a join token have no key an admin saw, so they can still be put on hold, and neither do hosts confirmed before the upgrade to host key checks. `hosts show` says so (`host_keys_accepted` in the API). Dismissed reported keys stay dismissed for later reports.

A host's agent asks sshd which host keys it uses rather than reading `/etc/ssh`, and reports nothing new while sshd can't say. Connections made with a replaced key go on until another machine turns out to have it. An agent reads its plan at once when the host's pinned keys change.

A name that both a server shared with the caller and a host a non-admin enrolled have is refused, naming both by id.

§7.11.2, §7.11.7, §7.35.4, §10.1, §13.8, §13.13 and §14.6 are updated.

## Why

The lead decided the rules for copied keys and for names. A copy that gets new keys doesn't free the original, since the copy's root could go back to the old key. Only an admin's decision holds against another host, since the first to report a key needn't own it. The cost is that root on a host can put another on hold until an admin decides, which is audited and named on the page. Naming the host in the certificate would remove the need for this, and is a separate issue.

Servers aren't affected: sshd on a server takes only a certificate naming that server, which an integration test checks against OpenSSH in both directions.
