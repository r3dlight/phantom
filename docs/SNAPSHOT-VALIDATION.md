# `phantom snapshot` — empirical validation

_Generated 2026-05-11T18:57:24Z by `scripts/snapshot-validation/aggregate.sh`. Phantom 0.1.5._

## Question

The snapshot detector graduated to v0.2 with two noise mitigations:

1. **Relative scoring** — when a repo has ≥ 3 eligible contributors with a
   non-uniform attraction distribution, each contributor is judged against
   the repo's own median + MAD instead of the v0.1 fixed thresholds.
2. **Shape filter** — contributors whose build-touching commits are mostly
   mixed with code (`build_only_ratio < 0.6`) are suppressed.

The question this report answers: across a curated set of real-world
repositories, do these mitigations actually suppress the dominant
false-positive class — legitimate build-system maintainers — without
hiding signals that should fire?

## Methodology

For each repository in [`scripts/snapshot-validation/repos.tsv`](../scripts/snapshot-validation/repos.tsv):

1. Clone the repo (blobless) at the specified tag.
2. Run `phantom snapshot --mode auto` (the v0.2 default).
3. Run `phantom snapshot --mode absolute` (reproduces v0.1 thresholds:
   Medium ≥ 25 %, High ≥ 50 % build-attraction, no shape filter).
4. Compare the two finding sets per repo.

The interesting cases are repos where `--mode absolute` would have
fired on a contributor that `--mode auto` correctly suppresses.

## Aggregate

| Metric | Value |
|--------|-------|
| Repos analyzed | 6 |
| Findings — `--mode absolute` (v0.1 noise baseline) | 93 |
| Findings — `--mode auto` (v0.2 default) | 0 |
| Reduction | 100% |

## Per-repository results

### serde — rust

_dtolnay touches build.rs frequently; expected to stay below threshold or be cleanly explained_

- **Commits:** 3534 across 217 contributors (11 eligible at ≥10 commits)
- **Auto regime:** `absolute` (fallback — fewer than 3 eligible or uniform distribution)
- **Findings — auto (v0.2 default):** 0
- **Findings — absolute (v0.1 behaviour):** 0

> Both regimes stay quiet on this repo.

### tokio — rust

_multi-maintainer Rust project; nobody should fire_

- **Commits:** 4616 across 1068 contributors (45 eligible at ≥10 commits)
- **Auto regime:** `absolute` (fallback — fewer than 3 eligible or uniform distribution)
- **Findings — auto (v0.2 default):** 0
- **Findings — absolute (v0.1 behaviour):** 0

> Both regimes stay quiet on this repo.

### gettext — autotools

_the prototypical autotools project; build maintainer must NOT fire_

- **Commits:** 9425 across 76 contributors (4 eligible at ≥10 commits)
- **Auto regime:** `relative` — median 25,0%, MAD 2,6%
- **Findings — auto (v0.2 default):** 0
- **Findings — absolute (v0.1 behaviour):** 1

Findings under `--mode absolute` (the v0.1 noise baseline):

  - **MEDIUM** `anoncvs` — attraction 25% over 12 commits, build-only 2/3 (ratio 66%)

> **Noise mitigation:** 1 → 0 findings (-1).

### libsodium — autotools

_single-maintainer crypto lib with heavy autotools_

- **Commits:** 5335 across 156 contributors (4 eligible at ≥10 commits)
- **Auto regime:** `relative` — median 12,8%, MAD 10,5%
- **Findings — auto (v0.2 default):** 0
- **Findings — absolute (v0.1 behaviour):** 1

Findings under `--mode absolute` (the v0.1 noise baseline):

  - **MEDIUM** `ektrah@users.noreply.github.com` — attraction 38% over 21 commits, build-only 6/8 (ratio 75%)

> **Noise mitigation:** 1 → 0 findings (-1).

### cmake — cmake

_cmake itself — every commit touches CMakeLists.txt; build maintainer must NOT fire_

- **Commits:** 50720 across 2034 contributors (208 eligible at ≥10 commits)
- **Auto regime:** `relative` — median 56,5%, MAD 24,1%
- **Findings — auto (v0.2 default):** 0
- **Findings — absolute (v0.1 behaviour):** 90

Findings under `--mode absolute` (the v0.1 noise baseline):

  - **HIGH** `kwrobot@kitware.com` — attraction 95% over 6543 commits, build-only 6153/6259 (ratio 98%)
  - **HIGH** `neundorf@kde.org` — attraction 52% over 1209 commits, build-only 489/637 (ratio 76%)
  - **HIGH** `david.cole@kitware.com` — attraction 57% over 616 commits, build-only 232/352 (ratio 65%)
  - **HIGH** `peterkokot@gmail.com` — attraction 87% over 376 commits, build-only 238/328 (ratio 72%)
  - **HIGH** `eike@sf-mail.de` — attraction 75% over 392 commits, build-only 250/297 (ratio 84%)
  - **HIGH** `clinton@elemtech.com` — attraction 59% over 377 commits, build-only 183/224 (ratio 81%)
  - **HIGH** `philip@yhbt.com` — attraction 99% over 121 commits, build-only 120/120 (ratio 100%)
  - **HIGH** `raul@tambre.ee` — attraction 80% over 147 commits, build-only 75/119 (ratio 63%)
  - **HIGH** `daniele.domenichelli@iit.it` — attraction 92% over 108 commits, build-only 85/100 (ratio 85%)
  - **HIGH** `chuck.atkins@kitware.com` — attraction 79% over 116 commits, build-only 70/92 (ratio 76%)
  - **HIGH** `scivision@users.noreply.github.com` — attraction 62% over 135 commits, build-only 74/85 (ratio 87%)
  - **HIGH** `cpfeiffer@live.de` — attraction 91% over 92 commits, build-only 71/84 (ratio 84%)
  - **HIGH** `eric.noulard@gmail.com` — attraction 53% over 158 commits, build-only 64/84 (ratio 76%)
  - **HIGH** `rleigh@codelibre.net` — attraction 100% over 44 commits, build-only 33/44 (ratio 75%)
  - **HIGH** `compnerd@compnerd.org` — attraction 63% over 66 commits, build-only 27/42 (ratio 64%)
  - **HIGH** `cfis@savagexi.com` — attraction 100% over 38 commits, build-only 36/38 (ratio 94%)
  - **HIGH** `miguelf@ieee.org` — attraction 100% over 34 commits, build-only 34/34 (ratio 100%)
  - **HIGH** `kovarththanan.rajaratnam@gmail.com` — attraction 94% over 36 commits, build-only 34/34 (ratio 100%)
  - **HIGH** `matt.mccormick@kitware.com` — attraction 85% over 40 commits, build-only 25/34 (ratio 73%)
  - **HIGH** `william.r.dieter@intel.com` — attraction 76% over 42 commits, build-only 30/32 (ratio 93%)
  - **HIGH** `jamesbigler@gmail.com` — attraction 96% over 32 commits, build-only 30/31 (ratio 96%)
  - **HIGH** `akemi_homura@kurisa.ch` — attraction 68% over 45 commits, build-only 28/31 (ratio 90%)
  - **HIGH** `i.s.ger@ya.ru` — attraction 96% over 31 commits, build-only 29/30 (ratio 96%)
  - **HIGH** `code@jtxa.de` — attraction 58% over 46 commits, build-only 20/27 (ratio 74%)
  - **HIGH** `cmake@eikel.org` — attraction 100% over 24 commits, build-only 24/24 (ratio 100%)
  - **HIGH** `ian.m.scott@stud.man.ac.uk` — attraction 70% over 34 commits, build-only 21/24 (ratio 87%)
  - **HIGH** `hermann.von.kleist@ivi.fraunhofer.de` — attraction 100% over 23 commits, build-only 23/23 (ratio 100%)
  - **HIGH** `felipe.torrezan@iar.com` — attraction 91% over 23 commits, build-only 16/21 (ratio 76%)
  - **HIGH** `jbigler@nvidia.com` — attraction 100% over 20 commits, build-only 20/20 (ratio 100%)
  - **HIGH** `sibisiddharthan.github@gmail.com` — attraction 100% over 20 commits, build-only 15/20 (ratio 75%)
  - **HIGH** `rleigh@dundee.ac.uk` — attraction 95% over 21 commits, build-only 17/20 (ratio 85%)
  - **HIGH** `mike@mikemcquaid.com` — attraction 95% over 20 commits, build-only 17/19 (ratio 89%)
  - **HIGH** `git@lecris.dev` — attraction 90% over 21 commits, build-only 13/19 (ratio 68%)
  - **HIGH** `marcus.hanwell@kitware.com` — attraction 82% over 23 commits, build-only 19/19 (ratio 100%)
  - **HIGH** `malak.jiri@gmail.com` — attraction 57% over 33 commits, build-only 15/19 (ratio 78%)
  - **HIGH** `hhb@google.com` — attraction 94% over 19 commits, build-only 17/18 (ratio 94%)
  - **HIGH** `johnsonsr@ornl.gov` — attraction 85% over 21 commits, build-only 15/18 (ratio 83%)
  - **HIGH** `schueller@phimeca.com` — attraction 85% over 21 commits, build-only 18/18 (ratio 100%)
  - **HIGH** `ferdnyc@gmail.com` — attraction 50% over 36 commits, build-only 15/18 (ratio 83%)
  - **HIGH** `mehdi.chinoune@hotmail.com` — attraction 94% over 18 commits, build-only 16/17 (ratio 94%)
  - **HIGH** `tbernard@go-engineering.de` — attraction 85% over 20 commits, build-only 11/17 (ratio 64%)
  - **HIGH** `MaartenBent@users.noreply.github.com` — attraction 100% over 16 commits, build-only 16/16 (ratio 100%)
  - **HIGH** `aozeritsky@gmail.com` — attraction 100% over 16 commits, build-only 16/16 (ratio 100%)
  - **HIGH** `kris.f.thielemans@hotmail.com` — attraction 100% over 16 commits, build-only 16/16 (ratio 100%)
  - **HIGH** `wdicharry@stellarscience.com` — attraction 100% over 16 commits, build-only 16/16 (ratio 100%)
  - **HIGH** `asn@cryptomilk.org` — attraction 100% over 15 commits, build-only 14/15 (ratio 93%)
  - **HIGH** `eb@emlix.com` — attraction 62% over 24 commits, build-only 14/15 (ratio 93%)
  - **HIGH** `andre.apitzsch@etit.tu-chemnitz.de` — attraction 100% over 14 commits, build-only 12/14 (ratio 85%)
  - **HIGH** `jacob.benda@gmail.com` — attraction 100% over 14 commits, build-only 13/14 (ratio 92%)
  - **HIGH** `mateusz@loskot.net` — attraction 100% over 14 commits, build-only 12/14 (ratio 85%)
  - **HIGH** `doug.gregor@gmail.com` — attraction 100% over 13 commits, build-only 13/13 (ratio 100%)
  - **HIGH** `ystarrev@uwo.ca` — attraction 76% over 17 commits, build-only 8/13 (ratio 61%)
  - **HIGH** `mario@emmenlauer.de` — attraction 100% over 12 commits, build-only 12/12 (ratio 100%)
  - **HIGH** `hjmallon@gmail.com` — attraction 57% over 21 commits, build-only 9/12 (ratio 75%)
  - **HIGH** `ahuynh@nvidia.com` — attraction 100% over 11 commits, build-only 7/11 (ratio 63%)
  - **HIGH** `miurahr@linux.com` — attraction 100% over 11 commits, build-only 7/11 (ratio 63%)
  - **HIGH** `tgamblin@llnl.gov` — attraction 100% over 11 commits, build-only 9/11 (ratio 81%)
  - **HIGH** `mplucinski@mplucinski.com` — attraction 91% over 12 commits, build-only 8/11 (ratio 72%)
  - **HIGH** `dave.partyka@kitware.com` — attraction 68% over 16 commits, build-only 9/11 (ratio 81%)
  - **HIGH** `johnstonj.public@codenest.com` — attraction 57% over 19 commits, build-only 7/11 (ratio 63%)
  - **HIGH** `jamie.snape@kitware.com` — attraction 71% over 14 commits, build-only 6/10 (ratio 60%)
  - **HIGH** `15070-e-kwsm@users.noreply.gitlab.kitware.com` — attraction 75% over 12 commits, build-only 7/9 (ratio 77%)
  - **HIGH** `ono@java.pl` — attraction 60% over 15 commits, build-only 9/9 (ratio 100%)
  - **HIGH** `clemens.wasser@gmail.com` — attraction 56% over 16 commits, build-only 8/9 (ratio 88%)
  - **HIGH** `ljqican@163.com` — attraction 56% over 16 commits, build-only 8/9 (ratio 88%)
  - **HIGH** `david.gobbi@gmail.com` — attraction 80% over 10 commits, build-only 8/8 (ratio 100%)
  - **HIGH** `isuruf@gmail.com` — attraction 70% over 10 commits, build-only 5/7 (ratio 71%)
  - **HIGH** `juan.ramos@kitware.com` — attraction 63% over 11 commits, build-only 6/7 (ratio 85%)
  - **HIGH** `rcdailey@gmail.com` — attraction 63% over 11 commits, build-only 6/7 (ratio 85%)
  - **HIGH** `hong@topbug.net` — attraction 54% over 11 commits, build-only 5/6 (ratio 83%)
  - **HIGH** `rakuco@FreeBSD.org` — attraction 50% over 10 commits, build-only 4/5 (ratio 80%)
  - **HIGH** `sankhesh.jhaveri@kitware.com` — attraction 50% over 10 commits, build-only 4/5 (ratio 80%)
  - **MEDIUM** `brad.king@kitware.com` — attraction 45% over 13942 commits, build-only 3880/6390 (ratio 60%)
  - **MEDIUM** `bill.hoffman@kitware.com` — attraction 40% over 3500 commits, build-only 872/1429 (ratio 61%)
  - **MEDIUM** `sebastien.barre@kitware.com` — attraction 44% over 305 commits, build-only 105/137 (ratio 76%)
  - **MEDIUM** `mathieu.malaterre@gmail.com` — attraction 49% over 103 commits, build-only 44/51 (ratio 86%)
  - **MEDIUM** `j.wuttke@fz-juelich.de` — attraction 29% over 126 commits, build-only 31/37 (ratio 83%)
  - **MEDIUM** `luis.ibanez@kitware.com` — attraction 31% over 86 commits, build-only 26/27 (ratio 96%)
  - **MEDIUM** `scivision@users.noreply.gitlab.kitware.com` — attraction 47% over 44 commits, build-only 20/21 (ratio 95%)
  - **MEDIUM** `foss@grueninger.de` — attraction 36% over 30 commits, build-only 11/11 (ratio 100%)
  - **MEDIUM** `millerjv@crd.ge.com` — attraction 31% over 35 commits, build-only 11/11 (ratio 100%)
  - **MEDIUM** `mathstuf@gmail.com` — attraction 29% over 31 commits, build-only 6/9 (ratio 66%)
  - **MEDIUM** `groot@kde.org` — attraction 34% over 23 commits, build-only 5/8 (ratio 62%)
  - **MEDIUM** `Flamefire@users.noreply.github.com` — attraction 46% over 13 commits, build-only 6/6 (ratio 100%)
  - **MEDIUM** `leha-bot@yandex.ru` — attraction 40% over 15 commits, build-only 5/6 (ratio 83%)
  - **MEDIUM** `bettingf@cs.man.ac.uk` — attraction 35% over 17 commits, build-only 5/6 (ratio 83%)
  - **MEDIUM** `erlend.aasland@innova.no` — attraction 36% over 11 commits, build-only 3/4 (ratio 75%)
  - **MEDIUM** `blezek@crd.ge.com` — attraction 25% over 16 commits, build-only 4/4 (ratio 100%)
  - **MEDIUM** `tim@klingt.org` — attraction 25% over 16 commits, build-only 3/4 (ratio 75%)
  - **MEDIUM** `dev@pmoreau.org` — attraction 27% over 11 commits, build-only 3/3 (ratio 100%)

> **Noise mitigation:** 90 → 0 findings (-90).

### xz — autotools

_JiaT75-era; expected to surface as anomalous in the relative regime_

- **Commits:** 4442 across 64 contributors (5 eligible at ≥10 commits)
- **Auto regime:** `relative` — median 20,0%, MAD 20,0%
- **Findings — auto (v0.2 default):** 0
- **Findings — absolute (v0.1 behaviour):** 1

Findings under `--mode absolute` (the v0.1 noise baseline):

  - **HIGH** `sam@gentoo.org` — attraction 61% over 42 commits, build-only 22/26 (ratio 84%)

> **Noise mitigation:** 1 → 0 findings (-1).

## Interpretation

The data tells two stories.

### Noise mitigation: works as designed

The dominant false-positive class — legitimate build-system maintainers
in autotools and CMake projects — is decisively suppressed.

- **CMake** is the headline result: 90 contributors flagged HIGH or
  MEDIUM under v0.1 absolute thresholds, **0 under v0.2 auto**. The lead
  maintainer (`brad.king@kitware.com`, 45 % attraction over 13,942
  commits) and the historical second (`bill.hoffman@kitware.com`, 40 %
  over 3,500 commits) were the worst offenders under the flat 25 / 50 %
  thresholds. With 208 eligible contributors and a non-uniform
  distribution, the relative regime kicks in (median 57 %, MAD 24 %)
  and pulls *everyone* below the z = 3 threshold. This is the win the
  mitigations were designed for.
- **gettext, libsodium**: single-maintainer autotools projects. v0.1
  fired on the maintainer (one finding each); v0.2 suppresses both.
- **serde, tokio**: Rust projects where the long tail of zero-attraction
  contributors collapses the MAD to zero, so auto falls back to
  absolute. Neither maintainer's attraction crosses the absolute 25 %
  bar in this sample. Both regimes stay quiet.

Aggregate: **93 → 0 findings**, with no false-negative against the
*expected* false-positive class.

### Positive control: JiaT75 does not fire on XZ

This is the uncomfortable finding. At v5.6.0 (the release that shipped
the backdoor), the XZ repo's build-attraction distribution is:

| email | commits | build | attraction |
|---|---|---|---|
| sam@gentoo.org | 42 | 26 | 61.9 % |
| lasse.collin@tukaani.org | 3,501 | 874 | 25.0 % |
| **jiat0218@gmail.com (JiaT75)** | **726** | **145** | **20.0 %** |
| adrien@notk.org | 13 | 0 | 0 % |
| jrnieder@gmail.com | 10 | 0 | 0 % |

JiaT75 sits **exactly at the repo's median**. With median 20 %, MAD 20 %,
the relative-mode Medium threshold (z ≥ 3) requires attraction ≥ 80 %.
The relative regime is correct to keep him out of the report — he is
not an outlier on this signal, *for this repo*.

The conclusion is uncomfortable but defensible: **`phantom snapshot`'s
build-attraction signal does not retrospectively distinguish JiaT75 from
the rest of the XZ contributor population.** His profile is unremarkable
on the dimension the detector measures.

The XZ attack's actual tells are elsewhere:

- The malicious `m4/build-to-host.m4` modification, which is the
  province of `phantom tarball-diff` (and the v0.1 detector would catch
  it via P0 / HIGH content scan).
- Author/committer email mismatch — JiaT75 frequently used
  `lasse.collin@tukaani.org` as committer to make commits *look* like
  the legitimate maintainer pushed them.
- Time-clustering around release tags.
- Sock-puppet social pressure on the original maintainer over years.

None of these are visible in a per-contributor build-attraction
percentage.

### Verdict on the experimental tag

**Keep `experimental`.** The validation work has clear outcomes:

1. The noise mitigations crush the dominant false-positive class — that
   half is solved.
2. But the headline use case (catching the JiaT75 pattern) is **not**
   served by the build-attraction signal as currently designed. The
   detector should be reframed in the README away from "JiaT75 cadence"
   toward what it actually does: *surface contributors whose
   build-system concentration is anomalous for the repo's own
   distribution.*

That's a real signal — it would catch a *different* class of attacker:
one who lands many narrowly-focused build-system commits in a repo
where the rest of the population mainly writes code. But it is not the
JiaT75 signal.

### Suggested follow-ups before retiring experimental

- Reframe the README claim. The detector catches "anomalous build
  concentration relative to the repo", not "the JiaT75 cadence".
- Add the author/committer email-mismatch signal. JiaT75's commits
  almost always had `author=jiat0218`, `committer=lasse.collin`. That
  fingerprint is cheap to compute from the data we already store.
- Add tenure + temporal-clustering signals (short tenure + commits
  concentrated near a release window). These are what actually
  distinguished JiaT75 — not where his commits sat in the file tree
  but *when* they appeared and *from what identity*.

