# `phantom snapshot` — empirical validation

_Generated 2026-12-09T13:00:34Z by `scripts/snapshot-validation/aggregate.sh`. Phantom 0.2.0._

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

1. Clone the repo (full clone) and check out the specified tag.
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
| Findings — `--mode absolute` (v0.1 noise baseline) | 89 |
| Findings — `--mode auto` (v0.2 default) | 0 |
| Reduction | 100% |

## Per-repository results

### serde — rust

_dtolnay touches build.rs frequently; expected to stay below threshold or be cleanly explained_

- **Commits:** 3388 across 207 contributors (11 eligible at ≥10 commits)
- **Auto regime:** `absolute` (fallback — fewer than 3 eligible or uniform distribution)
- **Findings — auto (v0.2 default):** 0
- **Findings — absolute (v0.1 behaviour):** 0

> Both regimes stay quiet on this repo.

### tokio — rust

_multi-maintainer Rust project; nobody should fire_

- **Commits:** 3803 across 909 contributors (37 eligible at ≥10 commits)
- **Auto regime:** `relative` — median 7.4%, MAD 4.4%
- **Findings — auto (v0.2 default):** 0
- **Findings — absolute (v0.1 behaviour):** 0

> Both regimes stay quiet on this repo.

### gettext — autotools

_the prototypical autotools project; build maintainer must NOT fire_

- **Commits:** 7930 across 72 contributors (4 eligible at ≥10 commits)
- **Auto regime:** `relative` — median 25.0%, MAD 2.2%
- **Findings — auto (v0.2 default):** 0
- **Findings — absolute (v0.1 behaviour):** 1

Findings under `--mode absolute` (the v0.1 noise baseline):

  - **MEDIUM** `anoncvs` — attraction 25% over 12 commits, build-only 2/3 (ratio 66%)

> **Noise mitigation:** 1 → 0 findings (-1).

### libsodium — autotools

_single-maintainer crypto lib with heavy autotools_

- **Commits:** 3909 across 121 contributors (4 eligible at ≥10 commits)
- **Auto regime:** `relative` — median 13.9%, MAD 11.4%
- **Findings — auto (v0.2 default):** 0
- **Findings — absolute (v0.1 behaviour):** 1

Findings under `--mode absolute` (the v0.1 noise baseline):

  - **MEDIUM** `ektrah@users.noreply.github.com` — attraction 28% over 14 commits, build-only 3/4 (ratio 75%)

> **Noise mitigation:** 1 → 0 findings (-1).

### cmake — cmake

_cmake itself — every commit touches CMakeLists.txt; build maintainer must NOT fire_

- **Commits:** 46441 across 1861 contributors (189 eligible at ≥10 commits)
- **Auto regime:** `relative` — median 56.2%, MAD 24.6%
- **Findings — auto (v0.2 default):** 0
- **Findings — absolute (v0.1 behaviour):** 87

Findings under `--mode absolute` (the v0.1 noise baseline):

  - **HIGH** `kwrobot@kitware.com` — attraction 95% over 5910 commits, build-only 5576/5665 (ratio 98%)
  - **HIGH** `neundorf@kde.org` — attraction 52% over 1207 commits, build-only 489/636 (ratio 76%)
  - **HIGH** `david.cole@kitware.com` — attraction 57% over 616 commits, build-only 232/352 (ratio 65%)
  - **HIGH** `eike@sf-mail.de` — attraction 75% over 392 commits, build-only 250/297 (ratio 84%)
  - **HIGH** `clinton@elemtech.com` — attraction 59% over 377 commits, build-only 183/224 (ratio 81%)
  - **HIGH** `philip@yhbt.com` — attraction 99% over 121 commits, build-only 120/120 (ratio 100%)
  - **HIGH** `raul@tambre.ee` — attraction 80% over 146 commits, build-only 74/118 (ratio 62%)
  - **HIGH** `daniele.domenichelli@iit.it` — attraction 92% over 108 commits, build-only 85/100 (ratio 85%)
  - **HIGH** `chuck.atkins@kitware.com` — attraction 79% over 116 commits, build-only 70/92 (ratio 76%)
  - **HIGH** `cpfeiffer@live.de` — attraction 91% over 92 commits, build-only 71/84 (ratio 84%)
  - **HIGH** `eric.noulard@gmail.com` — attraction 53% over 158 commits, build-only 64/84 (ratio 76%)
  - **HIGH** `scivision@users.noreply.github.com` — attraction 64% over 114 commits, build-only 65/73 (ratio 89%)
  - **HIGH** `rleigh@codelibre.net` — attraction 100% over 42 commits, build-only 33/42 (ratio 78%)
  - **HIGH** `compnerd@compnerd.org` — attraction 63% over 66 commits, build-only 27/42 (ratio 64%)
  - **HIGH** `miguelf@ieee.org` — attraction 100% over 34 commits, build-only 34/34 (ratio 100%)
  - **HIGH** `kovarththanan.rajaratnam@gmail.com` — attraction 94% over 36 commits, build-only 34/34 (ratio 100%)
  - **HIGH** `matt.mccormick@kitware.com` — attraction 85% over 40 commits, build-only 25/34 (ratio 73%)
  - **HIGH** `william.r.dieter@intel.com` — attraction 76% over 42 commits, build-only 30/32 (ratio 93%)
  - **HIGH** `jamesbigler@gmail.com` — attraction 96% over 32 commits, build-only 30/31 (ratio 96%)
  - **HIGH** `i.s.ger@ya.ru` — attraction 96% over 31 commits, build-only 29/30 (ratio 96%)
  - **HIGH** `akemi_homura@kurisa.ch` — attraction 68% over 41 commits, build-only 25/28 (ratio 89%)
  - **HIGH** `cmake@eikel.org` — attraction 100% over 24 commits, build-only 24/24 (ratio 100%)
  - **HIGH** `ian.m.scott@stud.man.ac.uk` — attraction 70% over 34 commits, build-only 21/24 (ratio 87%)
  - **HIGH** `code@jtxa.de` — attraction 58% over 41 commits, build-only 17/24 (ratio 70%)
  - **HIGH** `hermann.von.kleist@ivi.fraunhofer.de` — attraction 100% over 23 commits, build-only 23/23 (ratio 100%)
  - **HIGH** `jbigler@nvidia.com` — attraction 100% over 20 commits, build-only 20/20 (ratio 100%)
  - **HIGH** `sibisiddharthan.github@gmail.com` — attraction 100% over 20 commits, build-only 15/20 (ratio 75%)
  - **HIGH** `rleigh@dundee.ac.uk` — attraction 95% over 21 commits, build-only 17/20 (ratio 85%)
  - **HIGH** `mike@mikemcquaid.com` — attraction 95% over 20 commits, build-only 17/19 (ratio 89%)
  - **HIGH** `marcus.hanwell@kitware.com` — attraction 82% over 23 commits, build-only 19/19 (ratio 100%)
  - **HIGH** `malak.jiri@gmail.com` — attraction 57% over 33 commits, build-only 15/19 (ratio 78%)
  - **HIGH** `felipe.torrezan@iar.com` — attraction 94% over 19 commits, build-only 14/18 (ratio 77%)
  - **HIGH** `hhb@google.com` — attraction 94% over 19 commits, build-only 17/18 (ratio 94%)
  - **HIGH** `johnsonsr@ornl.gov` — attraction 85% over 21 commits, build-only 15/18 (ratio 83%)
  - **HIGH** `schueller@phimeca.com` — attraction 85% over 21 commits, build-only 18/18 (ratio 100%)
  - **HIGH** `tbernard@go-engineering.de` — attraction 85% over 20 commits, build-only 11/17 (ratio 64%)
  - **HIGH** `aozeritsky@gmail.com` — attraction 100% over 16 commits, build-only 16/16 (ratio 100%)
  - **HIGH** `kris.f.thielemans@hotmail.com` — attraction 100% over 16 commits, build-only 16/16 (ratio 100%)
  - **HIGH** `wdicharry@stellarscience.com` — attraction 100% over 16 commits, build-only 16/16 (ratio 100%)
  - **HIGH** `MaartenBent@users.noreply.github.com` — attraction 100% over 15 commits, build-only 15/15 (ratio 100%)
  - **HIGH** `asn@cryptomilk.org` — attraction 100% over 15 commits, build-only 14/15 (ratio 93%)
  - **HIGH** `mehdi.chinoune@hotmail.com` — attraction 93% over 16 commits, build-only 14/15 (ratio 93%)
  - **HIGH** `eb@emlix.com` — attraction 65% over 23 commits, build-only 14/15 (ratio 93%)
  - **HIGH** `andre.apitzsch@etit.tu-chemnitz.de` — attraction 100% over 14 commits, build-only 12/14 (ratio 85%)
  - **HIGH** `mateusz@loskot.net` — attraction 100% over 14 commits, build-only 12/14 (ratio 85%)
  - **HIGH** `doug.gregor@gmail.com` — attraction 100% over 13 commits, build-only 13/13 (ratio 100%)
  - **HIGH** `jacob.benda@gmail.com` — attraction 100% over 13 commits, build-only 13/13 (ratio 100%)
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
  - **HIGH** `ljqican@163.com` — attraction 60% over 15 commits, build-only 8/9 (ratio 88%)
  - **HIGH** `ono@java.pl` — attraction 60% over 15 commits, build-only 9/9 (ratio 100%)
  - **HIGH** `clemens.wasser@gmail.com` — attraction 56% over 16 commits, build-only 8/9 (ratio 88%)
  - **HIGH** `david.gobbi@gmail.com` — attraction 80% over 10 commits, build-only 8/8 (ratio 100%)
  - **HIGH** `isuruf@gmail.com` — attraction 70% over 10 commits, build-only 5/7 (ratio 71%)
  - **HIGH** `juan.ramos@kitware.com` — attraction 63% over 11 commits, build-only 6/7 (ratio 85%)
  - **HIGH** `rcdailey@gmail.com` — attraction 63% over 11 commits, build-only 6/7 (ratio 85%)
  - **HIGH** `hong@topbug.net` — attraction 54% over 11 commits, build-only 5/6 (ratio 83%)
  - **HIGH** `Flamefire@users.noreply.github.com` — attraction 50% over 12 commits, build-only 6/6 (ratio 100%)
  - **HIGH** `rakuco@FreeBSD.org` — attraction 50% over 10 commits, build-only 4/5 (ratio 80%)
  - **HIGH** `sankhesh.jhaveri@kitware.com` — attraction 50% over 10 commits, build-only 4/5 (ratio 80%)
  - **MEDIUM** `brad.king@kitware.com` — attraction 46% over 12710 commits, build-only 3647/5924 (ratio 61%)
  - **MEDIUM** `bill.hoffman@kitware.com` — attraction 38% over 3298 commits, build-only 847/1279 (ratio 66%)
  - **MEDIUM** `sebastien.barre@kitware.com` — attraction 44% over 305 commits, build-only 105/137 (ratio 76%)
  - **MEDIUM** `mathieu.malaterre@gmail.com` — attraction 49% over 103 commits, build-only 44/51 (ratio 86%)
  - **MEDIUM** `j.wuttke@fz-juelich.de` — attraction 29% over 126 commits, build-only 31/37 (ratio 83%)
  - **MEDIUM** `luis.ibanez@kitware.com` — attraction 31% over 86 commits, build-only 26/27 (ratio 96%)
  - **MEDIUM** `scivision@users.noreply.gitlab.kitware.com` — attraction 47% over 44 commits, build-only 20/21 (ratio 95%)
  - **MEDIUM** `ferdnyc@gmail.com` — attraction 46% over 32 commits, build-only 12/15 (ratio 80%)
  - **MEDIUM** `millerjv@crd.ge.com` — attraction 31% over 35 commits, build-only 11/11 (ratio 100%)
  - **MEDIUM** `foss@grueninger.de` — attraction 38% over 26 commits, build-only 10/10 (ratio 100%)
  - **MEDIUM** `mathstuf@gmail.com` — attraction 29% over 31 commits, build-only 6/9 (ratio 66%)
  - **MEDIUM** `groot@kde.org` — attraction 34% over 23 commits, build-only 5/8 (ratio 62%)
  - **MEDIUM** `peterkokot@gmail.com` — attraction 41% over 17 commits, build-only 6/7 (ratio 85%)
  - **MEDIUM** `leha-bot@yandex.ru` — attraction 42% over 14 commits, build-only 5/6 (ratio 83%)
  - **MEDIUM** `bettingf@cs.man.ac.uk` — attraction 35% over 17 commits, build-only 5/6 (ratio 83%)
  - **MEDIUM** `erlend.aasland@innova.no` — attraction 36% over 11 commits, build-only 3/4 (ratio 75%)
  - **MEDIUM** `tim@klingt.org` — attraction 26% over 15 commits, build-only 3/4 (ratio 75%)
  - **MEDIUM** `blezek@crd.ge.com` — attraction 25% over 16 commits, build-only 4/4 (ratio 100%)
  - **MEDIUM** `dev@pmoreau.org` — attraction 27% over 11 commits, build-only 3/3 (ratio 100%)

> **Noise mitigation:** 87 → 0 findings (-87).

### xz — autotools

_JiaT75-era; expected to surface as anomalous in the relative regime_

- **Commits:** 2299 across 42 contributors (3 eligible at ≥10 commits)
- **Auto regime:** `relative` — median 19.8%, MAD 1.6%
- **Findings — auto (v0.2 default):** 0
- **Findings — absolute (v0.1 behaviour):** 0

> Both regimes stay quiet on this repo.

## Interpretation

_Figures revised on 2026-12-09. The first version of this report (Phantom
0.1.5) was meant to describe each repository at the listed tag, but
`phantom snapshot` reads every ref, so branches and tags newer than the
tag were counted too. The harness now analyses only the history reachable
from the tag; counts are lower and reproducible. The conclusions below are
unchanged._

The data tells two stories.

### Noise mitigation: works as designed

The dominant false-positive class — legitimate build-system maintainers
in autotools and CMake projects — is decisively suppressed.

- **CMake** is the headline result: 87 contributors flagged HIGH or
  MEDIUM under v0.1 absolute thresholds, **0 under v0.2 auto**. The lead
  maintainer (`brad.king@kitware.com`, 46 % attraction over 12,710
  commits) and the historical second (`bill.hoffman@kitware.com`, 38 %
  over 3,298 commits) were the worst offenders under the flat 25 / 50 %
  thresholds. With 189 eligible contributors and a non-uniform
  distribution, the relative regime kicks in (median 56 %, MAD 25 %)
  and pulls *everyone* below the z = 3 threshold. This is the win the
  mitigations were designed for.
- **gettext, libsodium**: single-maintainer autotools projects. v0.1
  fired on one low-volume contributor in each (12 and 14 commits, just
  over the 25 % bar); v0.2 suppresses both.
- **serde**: the long tail of zero-attraction contributors collapses the
  MAD to zero, so auto falls back to absolute, and nobody crosses the
  25 % bar. **tokio** now qualifies for the relative regime (median 7 %,
  MAD 4 %) and stays quiet there too. Both regimes report nothing on
  either project.

Aggregate: **89 → 0 findings**, with no false-negative against the
*expected* false-positive class.

### Positive control: JiaT75 does not fire on XZ

This is the uncomfortable finding. At v5.6.0 (the release that shipped
the backdoor), counting only the history reachable from that tag, the XZ
repo's build-attraction distribution is:

| email | commits | build | attraction |
|---|---|---|---|
| lasse.collin@tukaani.org | 1,780 | 381 | 21.4 % |
| **jiat0218@gmail.com (JiaT75)** | **434** | **86** | **19.8 %** |
| adrien@notk.org | 11 | 0 | 0 % |

Only these three contributors reach the 10-commit eligibility bar.
JiaT75 sits **exactly at the repo's median** (19.8 %, MAD 1.6 %): his
z-score is 0, and the original maintainer is above him. The relative
regime is correct to keep him out of the report — he is not an outlier
on this signal, *for this repo*. The absolute regime stays quiet as
well: nobody reaches 25 %.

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
