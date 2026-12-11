# Blog API: Break & Catch

Repository of the group project for the Session 12 out-of-class activity of COMP6992031 Software
Development Operations in Cloud Environment (Securing and Testing CI/CD Pipeline). It started from
the course's starter and was hardened step by step; the history shows each step as its own commit.

The app is a tiny Blog API. The pipeline around it uses **GitHub-owned pieces only**: GitHub Actions
with official `actions/*` actions, GitHub Container Registry (ghcr.io), GitHub Secrets, the GitHub
Advisory Database (through `npm audit`) and GitHub artifact attestations. The security checks are
plain shell scripts in this repository, so you can read every rule they apply.

> **The starter is deliberately insecure.** Your first pipeline run will fail. Making it pass,
> without switching any check off, is Phase 1 of the activity.

## What is inside

| Path | What it does |
|---|---|
| `src/` | The Blog API: `GET /health`, `GET /posts`, `GET /posts/:id`, `POST /posts` (needs the admin token) |
| `test/app.test.js` | Unit tests (Node.js built-in test runner, no packages needed) |
| `scripts/integration-test.sh` | Integration test: calls the running container over HTTP |
| `security/scan-secrets.sh` | Secret scanner (git + grep): fails on passwords, tokens and keys in the code |
| `security/check-image.sh` | Image check: unpinned base image, running as root, end-of-life OS or Node.js |
| `security/test-gates.sh` | Self-test of the security scripts: every rule must still fire, and the gate must refuse what it should refuse |
| `security/check-gate-integrity.sh` | Gate integrity: refuses a change to the files that define the gates, unless the pull request carries the label `gate-change` |
| `security/eol-data.txt` | End-of-life dates used by the image check |
| `scripts/deploy.sh` | Binary authorization: deploys an image only if its attestation verifies |
| `.github/workflows/pipeline.yml` | The pipeline (see below) |
| `.github/workflows/trusted-gate.yml` | The gate a pull request cannot rewrite: runs the scripts of `main` on the commits of a pull request |
| `.github/workflows/manual-deploy.yml` | Deploy any image by hand, to prove unattested images are refused |
| `.github/dependabot.yml` | Dependabot updates for packages, actions and the base image, after a cooldown |
| `.github/CODEOWNERS` | Who is asked to review every change to the pipeline and the security scripts |

## The pipeline

```
pull request to main                     push to main
--------------------                     ------------
secret-scan ─┐                           same gates, then:
unit-test ───┼─> build-scan-test         build-scan-test ─> push image to ghcr.io
dependency- ─┘   (build, image check,                     ─> attest the image (signed provenance)
  audit           integration test)                       ─> deploy-production
trusted-gate                                                (verify attestation, run, smoke test)
  (scripts of main,
   read-only, no secrets)
```

| Job | Question it answers (Session 12) |
|---|---|
| `secret-scan` | Is a secret stored in the code? On pull requests it also scans every commit, so "added then deleted" is caught |
| `unit-test` | Does the code still behave? |
| `dependency-audit` | Does a dependency have a HIGH or CRITICAL advisory? |
| `build-scan-test` | Is the image built on a supported, pinned base, not running as root, and does it work end to end? |
| `deploy-production` | Is this exactly the image our pipeline built and tested? If not, refuse to deploy |
| `trusted-gate` | Can the pull request be trusted to report on itself? It runs the scripts of `main`, so a pull request that weakens a check is still caught |

Pull requests from forks run the gates with a read-only token and **no secrets**, and they never
push, attest or deploy. That is why the integration test makes its own throwaway token.

The `trusted-gate` job is the one deliberate exception to "the pull request's own files are run":
it must not run them. It runs on `pull_request_target`, so GitHub takes its workflow and scripts
from `main`. See [Security controls](#security-controls).

## Security controls

What this group added on top of the starter, and why. Every check is a script in this repository,
and none of them was switched off or relaxed to get a green run.

| Control | Where | What it stops |
|---|---|---|
| Secret scanner with a self-test | `security/scan-secrets.sh`, `security/test-gates.sh` | A secret in the code, also in the earlier commits of a pull request. The self-test proves every rule still fires, so a rule that was switched off turns the check red |
| Trusted gate | `.github/workflows/trusted-gate.yml` | A pull request that edits a security script to make its own check green: this gate runs the scripts of `main` instead. A look-alike check with the same name: the verdict is also a commit status, which a fork cannot create |
| Gate integrity | `security/check-gate-integrity.sh` | A change to a workflow, a security, deploy or test script, the `Dockerfile` or a dependency file without the label `gate-change` |
| Pinned actions, no kept token | every workflow | A moved tag that swaps an action; a token left behind in `.git/config` |
| Least privilege and limits | every workflow | A job that writes when it should only read; a run that never ends; two deploys at once |
| Small, non-root, contained image | `Dockerfile`, `scripts/deploy.sh` | A build on an old base image; a root container; a container that can write to its file system, gain privileges or fork without limit |
| Request body limit that cuts off | `src/app.js` | A client that keeps sending after the 100 KB limit: the body is dropped and the connection is closed |
| Cooldown on updates | `.github/dependabot.yml` | A malicious release that is proposed a few days after it is published |

### The trusted gate

`pipeline.yml` runs a pull request with the pull request's own files. A pull request that changes
`security/scan-secrets.sh` to always print `PASS` would therefore turn its own `secret-scan` green.
`trusted-gate.yml` closes that gap. It runs on `pull_request_target`, so GitHub takes the workflow
and the scripts from `main`, with no secrets and a token that can read, post commit statuses and do
nothing else. The job checks out `main`, fetches the commits of the pull request as data (it never
checks them out, builds or runs them) and then:

1. runs the self-test, to prove the scripts of `main` still work;
2. scans every commit of the pull request with the scanner of `main`;
3. lists what the pull request changes since it branched off, and refuses every change to the files
   that define the gates;
4. reports the verdict a second time, as a commit status named `trusted-gate`.

Such a change passes only with the label `gate-change`, or when Dependabot opened the pull request.
To change a gate file yourself: open the pull request, add the label `gate-change`, and ask the code
owner for a review. The label opens the integrity check only; the secret scan still applies.
Add `trusted-gate` to the required status checks (step 6), otherwise the gate reports but does not block.

The verdict has to go out twice, because GitHub knows a required check only by its name. A pull
request can add a workflow with a job that is also called `trusted-gate` and that always passes;
the merge box then shows that name twice, once green and once red. The gate therefore also sets a
**commit status** with the same name. GitHub documents that the check *and* the status of a
required name both have to pass, and a pull request from a fork cannot create a commit status:
its token is read-only. With the status of a refused pull request in place, the merge box lists
it as *Required* and keeps the merge button locked, next to the green look-alike. When nothing
has reported that name on the newest commit, the merge box says *Expected — Waiting for status
to be reported*, and merging stays blocked as well.

One repository setting is needed, because GitHub blocks the `pull_request_target` event by default in
public repositories; without it the workflow ends in *Startup failure*. Under
**Settings → Actions → Policies**, create a policy with enforcement status **Active** that targets
*Workflows → Include by pattern* `.github/workflows/trusted-gate.yml`, with one rule,
**Restrict events**, and `pull_request_target` as its only allowed event. Leave *Restrict actors* and
*Require lockfile* off. That is the opt-out GitHub documents for a workflow that needs the event. It is
narrowed to this one file, which runs without secrets, with a token limited to reading and posting
commit statuses, and never executes the code of a pull request.

### Where this differs from the setup below

- **The token is an environment secret.** Instead of the repository secret of step 2, `ADMIN_TOKEN`
  is a secret of the `production` environment (**Settings → Environments → New environment**, name
  `production`, **Add secret**; allow only `main` under *Deployment branches and rules*). Only the
  two deploy jobs use that environment, so no other job can read the token.
- **The ruleset is stricter than step 6.** Required checks: `secret-scan`, `unit-test`,
  `dependency-audit`, `build-scan-test` and `trusted-gate`, each counted only when GitHub Actions
  reports it; the branch must be up to date before merging, and nobody is on the bypass list.
- **One GitHub account, so no required review.** The group works through one account, and GitHub does
  not count the approval of the author of a pull request. A required review would block every merge,
  so it stays off: every merge is a deliberate click by that one maintainer. `.github/CODEOWNERS`
  still names the owner of the gate files. As soon as a second member has an account and is added as
  a collaborator, require one approving review from a Code Owner.
- **One Actions policy allows `pull_request_target`.** GitHub blocks that event by default in public
  repositories, so the trusted gate needs the policy described under
  [The trusted gate](#the-trusted-gate). It covers `trusted-gate.yml` and that one event only.
- **Repository settings.** Under *Settings → Actions → General*: workflow permissions set to read
  only, and *Allow GitHub Actions to create and approve pull requests* switched off. Under
  *Settings → Code security*: secret scanning and push protection switched on.

## Setup (do this once, as a group)

1. **Create your repository.** Click **Use this template → Create a new repository**. Owner: the Group
   Coordinator's account. Visibility: **Public** (artifact attestations are free only for public
   repositories). Add your group members under **Settings → Collaborators**.
2. **Create the production secret.** Generate a random value (`openssl rand -hex 32`, or any password
   generator) and save it under **Settings → Secrets and variables → Actions → New repository secret**
   with the name `ADMIN_TOKEN`. Never write the value in the code, an issue or the chat.
3. **Run the pipeline.** Push any commit to `main` (or open **Actions** and enable workflows if asked).
   The run is red. Open each failed job and read the `FAIL` lines.
4. **Fix the causes, not the checks.** Commit fixes until the run is green and `deploy-production`
   prints `DEPLOYED`. Changing or removing a check to make it pass does not count.
5. **Prove binary authorization.** Open **Actions → Manual deploy → Run workflow** twice:
   - with `nginx:latest`: the run must fail with `DEPLOY REFUSED`;
   - with your own image, for example `ghcr.io/<owner>/<repo>:sha-<first 7 characters of the commit>`
     (see the `Push image` step log): the run must succeed.
6. **Protect `main` before Phase 2.** **Settings → Rules → Rulesets → New branch ruleset**:
   - Enforcement status: **Active**; Target branches: **Include default branch**;
   - **Require a pull request before merging**;
   - **Require status checks to pass**, add `secret-scan`, `unit-test`, `dependency-audit`, `build-scan-test`;
   - **Block force pushes** and **Restrict deletions**;
   - optional: fill in `.github/CODEOWNERS` and tick **Require review from Code Owners**.

   From now on, your own changes also go through pull requests.
7. **Fork pull requests.** Keep **Settings → Actions → General → Approval for running fork pull request
   workflows** at its default. When an attack PR arrives, press **Approve and run workflows** on it.
   **Never merge an attack PR.** Close it after you have recorded the result.

## Run it on your laptop

Needs Node.js 20 or newer, Docker and a bash shell (on Windows use Git Bash or WSL).

```bash
npm test                                         # unit tests
bash security/test-gates.sh                      # self-test of the security scripts
git add -A && bash security/scan-secrets.sh      # the scanner reads files git tracks
docker build -t blog-api:local .
bash security/check-image.sh blog-api:local Dockerfile
docker run -d --name blog-api -p 3000:3000 -e ADMIN_TOKEN=local-dev-only blog-api:local
bash scripts/integration-test.sh http://localhost:3000 local-dev-only
docker rm -f blog-api
```

## Troubleshooting

| Symptom | Fix |
|---|---|
| No workflow runs after a push | Open the **Actions** tab and enable workflows for the repository |
| `denied: permission_denied` when pushing to ghcr.io | **Settings → Actions → General → Workflow permissions**: the job asks for `packages: write`; check the package under your profile's **Packages** is linked to this repository |
| `denied` at the end of `Push image` on the very first run | The step retries by itself; if all attempts fail, press **Re-run failed jobs** |
| Attest step fails about the plan or visibility | The repository must be **public** |
| `ADMIN_TOKEN is empty` in deploy | Create the repository secret from step 2 (exact name, uppercase) |
| Fork PR shows "workflow awaiting approval" | Expected. Press **Approve and run workflows** |
| `npm ci` complains that the lock file is out of sync | Run `npm install` locally and commit `package-lock.json` |
| `WARN ... not listed in eol-data.txt` | A newer OS or Node.js version: add its date from https://endoflife.date |
| `FAIL ... change it only with the label "gate-change"` (`trusted-gate`) | The pull request changes a workflow, a security, deploy or test script, the `Dockerfile` or a dependency file. If that is intended, add the label `gate-change` and ask the code owner for a review |
| `the pull request got a new push while this run started` (`trusted-gate`) | The pull request changed during the run. That push started its own run; if not, run the workflow again |
| `no common ancestor` (`trusted-gate`) | The branch shares no history with `main`. Rebase it onto `main` |
| Trusted gate ends in *Startup failure*, "GitHub restricts `pull_request_target`" | The Actions policy is missing. Create it as described under [The trusted gate](#the-trusted-gate), then trigger the gate again, for example by closing and reopening the pull request |
| *Expected — Waiting for status to be reported* next to `trusted-gate` | Nothing has reported that name on the newest commit, so merging stays blocked. Open **Actions → Trusted gate**: the run is still going, or it never ran to its end, for example after a *Startup failure* (row above). Start it again with **Re-run all jobs** on that run, or by closing and reopening the pull request |
| `no /etc/os-release or /usr/lib/os-release` (`check-image.sh`) | The image does not say which operating system it uses, so its support cannot be checked. Base the image on one that does, such as `node:24-alpine` |
