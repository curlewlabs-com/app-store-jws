# Security policy

Report suspected vulnerabilities privately using
[GitHub private vulnerability reporting](https://github.com/curlewlabs-com/app-store-jws/security/advisories/new).
Include the affected release or source revision, the runtime and its version,
the input that shows the problem (a JWS or certificate, with anything private
removed), and what you observed against what you expected. Do not put a working
forgery in a public issue.

A payload verified against the pinned Apple root that the App Store did not
sign is a vulnerability. So is an input the verifier throws on instead of
refusing, or a certificate the reader decodes differently from strict DER.
The limits the README states under "What is verified, and what is not" - no revocation
check, no check of which app or environment a payload is for - are the design,
not vulnerabilities, though reports that one of them is wrongly described are
welcome.

Curlew Labs maintains this repository; Jeffrey Wall
([jeffwall-curlewlabs](https://github.com/jeffwall-curlewlabs)) is the release
and security contact through GitHub. Reports are reviewed on a best-effort basis
without a guaranteed response time. Fixes target the latest release; older
releases have no promised backport.
