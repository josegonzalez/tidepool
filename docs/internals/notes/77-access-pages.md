# #77 Access pages

## What the PRD said

§14.8 sketched one page with the request form on top, then what to approve, then the caller's requests and grants. It gave break-glass a button, and said nothing of its review, of the grants of others, or of a page for a single request.

## What was done

`/access` has tabs, and a request, a review and the two forms have pages of their own. §14.8 describes them.

Everything goes through `hosts.Service` as the caller the API would see. Two things were added there. `CheckRequest` returns the hosts a request would cover, so that one for labels shows them first, as `CheckBreakGlass` does for break-glass. `MayReview` says whether an admin may complete a review, so that the page doesn't offer them their own.

A request, a use of break-glass and an approval are always sent with the hosts that the page showed. When the form's host, labels or login changed since, the hosts are shown again instead.

A form is taken once, so that reloading the page doesn't ask twice.

Reviews are listed with a link rather than drawn whole in the tab, as the list the service gives has no sessions.

Nobody is offered an account of their own on a host that makes none, or can ask for one there. Before, the API, the commands and the pages offered it to somebody for whom a login with their name is mapped, and to admins. All three go by `lapsed()` in `internal/hosts/requests.go`.

`hosts.Service` also has lists of its own for the page, `OwnRequests` and `ToDecide`, as the API's list has the newest 200 of everyone's and could leave out what the caller has.

The page says that something was done only when that is so, as anyone can write the address with the notice.

The pages don't reload by themselves, and approvers are told nothing yet; the page after a request says to send its address.

## Where it differs from the drawing

- The reviews tab is a table with a page for each review, where the drawing has them whole in the tab.
- Breaking the glass asks again on a page of its own instead of in a dialog, so that it works without scripts and names the hosts as they are then.
- A request for labels shows its hosts before it can be sent.
- A review's page says that a session can be missing from it while some still run.

## Why

The user picked tabs and pages from three drawn variants, wanted an approval to name its hosts instead of asking again, a reason for each denial, and break-glass to always ask again.
