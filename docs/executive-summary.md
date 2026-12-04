# Executive Summary: VulnTracker Security Review

**For:** CISO &nbsp;|&nbsp; **Reading time:** 5 minutes

## The short version

VulnTracker keeps a company's list of **unfixed security weaknesses**, which is exactly the information an
attacker would most like to have. When I started, it was **not safe to put in front of real customers**: anyone
who created a free account could read other customers' data, the secret that proves who a user is sat in plain
view in the source code, and every user's password was being written into the server's log files. Those problems
are fixed, and each fix is backed by an automated test. The service is now **reasonable for an internal pilot**.
It is **not yet ready for external customers**, for the three reasons below.

## Before and after

| Question | Before | After |
|---|---|---|
| Can one customer see another's data? | **Yes**, through two routes | No. Each user sees only their own |
| Can someone forge a login? | The signing secret was in the code, so a forged login was within reach | Secrets live outside the code, and the service refuses to start without them |
| Are passwords exposed? | Written to the logs on every sign-in | Never logged |
| Third-party components with known flaws | Over 70 reported weaknesses across both services (some are duplicates) | **None** known, confirmed by re-checking |
| Error screens | Revealed internal details to anyone | Show a plain message; details stay in internal logs |
| The new "share a report" feature | Did not exist | Built with 24-hour expiry and an optional password. Testing it showed the server's own log recorded the secret link, which I fixed |
| Packaging for deployment | None | Runs without administrator rights, takes its secrets from a secrets vault, and only accepts traffic from the front door |

**Overall:** before, *not fit for use*; after, *acceptable for internal use, with known gaps*.

One lesson for how we review software: the automated tools found 4 problems in our own code. Careful reading found
about ten more, including the most serious access-control gaps. Tools are a floor, not a verdict.

## Top three risks that remain, and why

1. **The notification service has no access control.** Anyone who can reach it could trick it into contacting
   internal systems. **Why it remains:** it was explicitly outside the scope of this work, and fixing it needs a
   decision on how our services prove their identity to each other. **Limit today:** it is not exposed by the
   deployment I built. It must stay internal.
2. **Account protection is weak.** Anyone can sign up, there is no limit on password guesses, and there is no
   minimum password strength. **Why it remains:** the right fix is our company sign-in with a second factor,
   and that depends on an identity system I do not have. Adding local patches would be wasted work.
3. **Unfixed flaws in the underlying operating-system parts of the package** (2 rated critical and 92 high by
   score). **Why it remains:** the vendor has not released fixes, so nothing in our code can remove them. I found
   no way for an outsider to reach them, an attacker would first need a foothold inside, and the package is
   locked down to make that hard.

Separately, the old passwords and keys that were in the code are still visible in the project's history. They
must be **replaced before any real use**; they cannot be erased.

## Recommended next steps

**Before any real data goes in (about two weeks):**
- Replace the old secrets and add automatic checks that block new ones.
- Put access control on the notification service, or leave it out of the first release.
- Add limits on sign-in attempts, and connect to company single sign-on with a second factor.
- Make security checks part of every build (about half a day of work).

**Before external customers (one to two months):**
- Move to a proper database with encryption and backups. Today's data is lost when the service restarts.
- Let users withdraw a shared link early, and record who opened it.
- Commission an independent penetration test.
- Add monitoring and alerts for unusual sign-ins and link access.
- Rebuild the package weekly so vendor fixes arrive quickly.

**Decisions needed from you:** confirm that single sign-on is required, whether the notification service ships in
version one, and the budget for the penetration test.
