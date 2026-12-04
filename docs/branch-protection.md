# Branch protection

Configure branch protection for `main` in GitHub:

* Require a pull request before merging.
* Require status checks to pass: `Lint and test`, `Secret scan`,
  `Trivy filesystem scan`, `Build and scan image`, and `Compose smoke test`.
* Require branches to be up to date before merging.
* Do not allow force pushes or deletions.
* Require review from at least one maintainer.

These checks run on pull requests and on pushes to `main`. Untrusted pull
requests run only on the standard GitHub-hosted runner without deployment
secrets.
