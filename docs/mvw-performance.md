# Second Shift performance at 20,000-seat enterprise scale

Measure the six workloads on a local PostgreSQL 16 database using the
resource limits in the Azure kit. The hosted benchmark builds the Azure
image and checks the effective Linux CPU quota and memory limit in the
container before starting. The traffic driver runs outside that quota.
It uses a synthetic signed-in workspace and a local Teams signer and
connector. Timings are end-to-end HTTP milliseconds.

The serial run samples each operation four times without concurrency.
The 100-person burst starts one page request per person at the same time,
with traffic split among the three pages. The initial 500-person steady
comparisons last 60 seconds. Each person opens a page every 30 seconds.
Each of 100 agents screens and reports a run every 30 seconds. Ten Teams
card decisions are distributed over the same interval. All attempts count
in the distribution, including refused requests.

The serial target is under 200 ms for every sample. The burst target is 95%
of pages under 2 seconds. The steady target is 95% of pages under 1 second
and no failed page or Teams requests.

### Before request-cost changes, 0.5 CPU and 1 GiB

[Hosted run](https://github.com/Daybreak-AI-Labs/MVW-Second-Shift/actions/runs/45535250824)

| Scenario | Operation | Median | P95 | Maximum | Under target | Errors |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| Serial | Home | 197.76 | 202.11 | 202.11 | 2/4 | 0 |
| Serial | Outside agents | 90.27 | 97.01 | 97.01 | 4/4 | 0 |
| Serial | Approvals | 177.17 | 199.87 | 199.87 | 4/4 | 0 |
| Serial | Screen | 58.41 | 59.06 | 59.06 | 4/4 | 0 |
| Serial | Report run | 107.08 | 110.15 | 110.15 | 4/4 | 0 |
| Serial | Teams card | 113.94 | 167.93 | 167.93 | 4/4 | 0 |

| Scenario | Operation | Median | P95 | Maximum | Under target | Errors |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| Burst | Home | 21,464.48 | 24,632.30 | 24,634.92 | 0/34 | 0 |
| Burst | Outside agents | 24,580.39 | 24,659.07 | 24,663.18 | 0/33 | 0 |
| Burst | Approvals | 20,847.26 | 24,641.76 | 24,642.97 | 0/33 | 0 |

| Scenario | Operation | Median | P95 | Maximum | Under target | Errors |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| Steady | Home | 87,861.94 | 110,232.82 | 112,067.49 | 1/333 | 0 |
| Steady | Outside agents | 95,414.50 | 126,945.61 | 128,211.16 | 2/334 | 0 |
| Steady | Approvals | 84,186.55 | 110,472.16 | 112,425.92 | 0/333 | 0 |
| Steady | Screen | 32,037.66 | 92,911.80 | 97,118.60 | 2/200 | 115 |
| Steady | Report run | 36,348.56 | 93,017.84 | 96,587.27 | 1/200 | 105 |
| Steady | Teams card | 101,203.42 | 114,077.75 | 114,077.75 | 0/10 | 0 |

The baseline missed all three latency targets. Home was the only serial
operation that crossed 200 ms. The steady run recorded no page or Teams
failures and 220 agent gateway capacity refusals.

The cProfile run recorded 945 named-record reads across start-up, fixture
preparation and the serial sample. Existence checks accounted for 542 of
those reads. Run reports and some screens reopened the world model, which
rechecked the PostgreSQL schema and row policies. The page and card traces
also repeated roster access and approval reads.

### After request-cost changes, 0.5 CPU and 1 GiB

[Hosted run](https://github.com/Daybreak-AI-Labs/MVW-Second-Shift/actions/runs/45535952387)

| Scenario | Operation | Median | P95 | Maximum | Under target | Errors |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| Serial | Home | 113.93 | 135.06 | 135.06 | 4/4 | 0 |
| Serial | Outside agents | 77.83 | 118.36 | 118.36 | 4/4 | 0 |
| Serial | Approvals | 83.71 | 85.62 | 85.62 | 4/4 | 0 |
| Serial | Screen | 59.92 | 60.91 | 60.91 | 4/4 | 0 |
| Serial | Report run | 75.51 | 78.95 | 78.95 | 4/4 | 0 |
| Serial | Teams card | 129.05 | 160.14 | 160.14 | 4/4 | 0 |

| Scenario | Operation | Median | P95 | Maximum | Under target | Errors |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| Burst | Home | 12,254.61 | 15,433.82 | 15,434.66 | 0/34 | 0 |
| Burst | Outside agents | 12,325.27 | 14,490.67 | 14,594.10 | 0/33 | 0 |
| Burst | Approvals | 12,226.01 | 15,180.33 | 15,432.51 | 0/33 | 0 |

| Scenario | Operation | Median | P95 | Maximum | Under target | Errors |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| Steady | Home | 63,631.41 | 79,697.44 | 82,793.37 | 0/333 | 0 |
| Steady | Outside agents | 62,876.95 | 77,471.98 | 80,935.05 | 0/334 | 0 |
| Steady | Approvals | 63,341.52 | 79,376.36 | 81,270.16 | 0/333 | 0 |
| Steady | Screen | 17,364.94 | 85,012.51 | 91,901.06 | 4/200 | 107 |
| Steady | Report run | 21,455.57 | 87,800.09 | 93,649.31 | 1/200 | 123 |
| Steady | Teams card | 61,314.61 | 79,120.07 | 79,120.07 | 0/10 | 0 |

Home went under 200 ms in all four serial samples. The 100-person mixed
burst is faster, and its page times are still above two seconds. The
steady workload still queues work. Job 2 increases the available CPU
for that workload.

### Four workers, 4 vCPU and 8 GiB

[Hosted run](https://github.com/Daybreak-AI-Labs/MVW-Second-Shift/actions/runs/45538236449)

| Scenario | Operation | Median | P95 | Maximum | Under target | Errors |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| Serial | Home | 109.99 | 125.95 | 125.95 | 4/4 | 0 |
| Serial | Outside agents | 77.35 | 85.30 | 85.30 | 4/4 | 0 |
| Serial | Approvals | 79.21 | 81.69 | 81.69 | 4/4 | 0 |
| Serial | Screen | 61.42 | 62.90 | 62.90 | 4/4 | 0 |
| Serial | Report run | 78.95 | 82.99 | 82.99 | 4/4 | 0 |
| Serial | Teams card | 127.62 | 162.10 | 162.10 | 4/4 | 0 |

| Scenario | Operation | Median | P95 | Maximum | Under target | Errors |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| Burst | Home | 2,869.82 | 2,993.48 | 2,993.59 | 6/34 | 0 |
| Burst | Outside agents | 2,237.12 | 2,645.32 | 2,991.06 | 7/33 | 0 |
| Burst | Approvals | 2,563.49 | 2,970.59 | 2,992.41 | 5/33 | 0 |

| Scenario | Operation | Median | P95 | Maximum | Under target | Errors |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| Steady | Home | 109.49 | 176.19 | 590.77 | 333/333 | 0 |
| Steady | Outside agents | 59.53 | 139.26 | 460.85 | 334/334 | 0 |
| Steady | Approvals | 74.45 | 107.43 | 544.70 | 333/333 | 0 |
| Steady | Screen | 53.63 | 273.51 | 718.25 | 200/200 | 0 |
| Steady | Report run | 91.14 | 284.52 | 943.58 | 200/200 | 0 |
| Steady | Teams card | 219.16 | 380.65 | 380.65 | 10/10 | 0 |

Under steady traffic, 1,000/1,000 pages finished under 1 second (highest page p95
176 ms) with 0 page or Teams failures. All serial requests finished under 200 ms.
In the burst, 18/100 pages finished under 2 seconds. The burst target remains
open.

### Sessions and recorder stores in PostgreSQL, 4 vCPU and 8 GiB

[Hosted run](https://github.com/Daybreak-AI-Labs/MVW-Second-Shift/actions/runs/45539524408)

| Scenario | Operation | Median | P95 | Maximum | Under target | Errors |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| Serial | Home | 98.74 | 123.98 | 123.98 | 4/4 | 0 |
| Serial | Outside agents | 72.84 | 73.39 | 73.39 | 4/4 | 0 |
| Serial | Approvals | 73.39 | 74.79 | 74.79 | 4/4 | 0 |
| Serial | Screen | 58.32 | 60.83 | 60.83 | 4/4 | 0 |
| Serial | Report run | 72.08 | 77.00 | 77.00 | 4/4 | 0 |
| Serial | Teams card | 116.16 | 141.20 | 141.20 | 4/4 | 0 |

| Scenario | Operation | Median | P95 | Maximum | Under target | Errors |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| Burst | Home | 3,342.76 | 3,386.31 | 3,387.04 | 8/34 | 0 |
| Burst | Outside agents | 3,353.17 | 3,397.58 | 3,398.04 | 9/33 | 0 |
| Burst | Approvals | 3,338.92 | 3,382.56 | 3,382.67 | 9/33 | 0 |

| Scenario | Operation | Median | P95 | Maximum | Under target | Errors |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| Steady | Home | 62.97 | 107.61 | 144.75 | 333/333 | 0 |
| Steady | Outside agents | 36.91 | 80.82 | 105.49 | 334/334 | 0 |
| Steady | Approvals | 69.87 | 76.41 | 99.52 | 333/333 | 0 |
| Steady | Screen | 29.88 | 70.75 | 151.19 | 200/200 | 0 |
| Steady | Report run | 76.02 | 81.82 | 114.85 | 200/200 | 0 |
| Steady | Teams card | 123.08 | 165.88 | 165.88 | 10/10 | 0 |

Under steady traffic, 1,000/1,000 pages finished under 1 second (highest page p95
108 ms) with 0 page or Teams failures. All serial requests finished under 200 ms.
In the burst, 26/100 pages finished under 2 seconds. The burst target remains
open.

### Size of the old identity records

The sample uses one fixed-length synthetic person, sign-in name, name and
revocation timestamp per employee. Each person has two subject identifiers
(an Entra object ID and an email) and one Teams link. Sizes use the old JSON
formatters and measure the payload before any account profile encryption.

| Record | Bytes per additional person | Serialized bytes at 20,000 people |
| --- | ---: | ---: |
| Account names | 148 | 2,960,027 |
| Sign-in subject identifiers | 300 | 6,000,000 |
| Teams links | 240 | 4,800,057 |
| Signed-out sessions | 74 | 1,480,002 |

The old subject directory accepted 13,981 such people (4,194,300 bytes).
It refused at 13,982 (4,194,600 bytes). The old Teams limit allowed 5,000
links (1,200,057 bytes) and refused the 5,001st link.

PostgreSQL now updates individual records. Sign-in uses the same indexed
statements and touches the same number of rows with 25 or 25,000 people
already recorded. The sign-in directory and Teams each support at least
50,000 people in PostgreSQL.

### Per-person records, 4 vCPU and 8 GiB

[Hosted run](https://github.com/Daybreak-AI-Labs/MVW-Second-Shift/actions/runs/45540903746)

| Scenario | Operation | Median | P95 | Maximum | Under target | Errors |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| Serial | Home | 104.91 | 106.01 | 106.01 | 4/4 | 0 |
| Serial | Outside agents | 75.20 | 76.31 | 76.31 | 4/4 | 0 |
| Serial | Approvals | 77.72 | 104.94 | 104.94 | 4/4 | 0 |
| Serial | Screen | 60.91 | 60.97 | 60.97 | 4/4 | 0 |
| Serial | Report run | 74.62 | 79.07 | 79.07 | 4/4 | 0 |
| Serial | Teams card | 121.84 | 153.06 | 153.06 | 4/4 | 0 |

| Scenario | Operation | Median | P95 | Maximum | Under target | Errors |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| Burst | Home | 3,322.23 | 3,736.84 | 3,737.05 | 7/34 | 0 |
| Burst | Outside agents | 3,365.01 | 3,741.69 | 3,743.86 | 7/33 | 0 |
| Burst | Approvals | 3,311.10 | 3,732.69 | 3,733.47 | 9/33 | 0 |

| Scenario | Operation | Median | P95 | Maximum | Under target | Errors |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| Steady | Home | 76.05 | 110.92 | 122.30 | 333/333 | 0 |
| Steady | Outside agents | 40.70 | 83.12 | 115.77 | 334/334 | 0 |
| Steady | Approvals | 72.05 | 79.99 | 115.95 | 333/333 | 0 |
| Steady | Screen | 32.31 | 71.44 | 122.60 | 200/200 | 0 |
| Steady | Report run | 79.06 | 85.15 | 119.64 | 200/200 | 0 |
| Steady | Teams card | 131.96 | 212.21 | 212.21 | 10/10 | 0 |

Every serial sample finished under 200 ms. All 1,000 steady pages finished
within one second (highest page p95 111 ms) with no page or Teams failures.
In the 100-person burst, 23 pages finished within two seconds and page p95
reached 3.74 seconds. The burst target remains open.

### Full 20,000-seat enterprise workload and the selected Azure limits

[Hosted run](https://github.com/Daybreak-AI-Labs/MVW-Second-Shift/actions/runs/45551358398/job/138993038063)

| Scenario | Operation | Median | P95 | Maximum | Under target | Errors |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| Serial | Home | 72.96 | 73.86 | 73.86 | 4/4 | 0 |
| Serial | Outside agents | 62.17 | 62.45 | 62.45 | 4/4 | 0 |
| Serial | Approvals | 60.49 | 61.97 | 61.97 | 4/4 | 0 |
| Serial | Screen | 59.76 | 61.90 | 61.90 | 4/4 | 0 |
| Serial | Report run | 74.55 | 76.21 | 76.21 | 4/4 | 0 |
| Serial | Teams card | 117.17 | 151.83 | 151.83 | 4/4 | 0 |

| Scenario | Operation | Median | P95 | Maximum | Under target | Errors |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| Burst | Home | 904.43 | 1,420.32 | 1,426.68 | 34/34 | 0 |
| Burst | Outside agents | 815.77 | 1,368.75 | 1,407.08 | 33/33 | 0 |
| Burst | Approvals | 870.61 | 1,381.34 | 1,384.05 | 33/33 | 0 |

| Scenario | Operation | Median | P95 | Maximum | Under target | Errors |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| Steady | Home | 34.62 | 54.82 | 88.12 | 667/667 | 0 |
| Steady | Outside agents | 23.56 | 37.50 | 78.34 | 667/667 | 0 |
| Steady | Approvals | 18.40 | 30.08 | 52.27 | 666/666 | 0 |
| Steady | Screen | 34.97 | 46.46 | 94.02 | 400/400 | 0 |
| Steady | Report run | 38.96 | 58.37 | 105.33 | 400/400 | 0 |
| Steady | Teams card | 114.47 | 180.51 | 180.51 | 10/10 | 0 |

| Scenario | Operation | Median | P95 | Maximum | Under target | Errors |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| 500 arriving | Home | 2,586.60 | 4,986.82 | 5,214.89 | 63/167 | 0 |
| 500 arriving | Outside agents | 2,587.75 | 4,857.71 | 5,203.69 | 63/167 | 0 |
| 500 arriving | Approvals | 2,468.06 | 4,772.29 | 5,174.12 | 68/166 | 0 |
| Steady with 25 agents | Home | 34.72 | 42.07 | 78.90 | 667/667 | 0 |
| Steady with 25 agents | Outside agents | 23.82 | 29.14 | 60.71 | 667/667 | 0 |
| Steady with 25 agents | Approvals | 15.36 | 18.63 | 49.92 | 666/666 | 0 |
| Steady with 25 agents | Screen | 32.68 | 49.10 | 78.89 | 100/100 | 0 |
| Steady with 25 agents | Report run | 39.44 | 57.85 | 79.11 | 100/100 | 0 |
| Steady with 25 agents | Teams card | 91.03 | 122.66 | 122.66 | 10/10 | 0 |
| 100 agents arriving | Screen | 985.96 | 2,946.68 | 3,104.47 | 76/100 | 0 |
| 100 agents arriving | Report run | 845.87 | 2,626.29 | 2,856.14 | 87/100 | 0 |

The speed gates passed with 100/100 burst pages under two seconds and
2,000/2,000 steady pages under one second. Every serial sample finished
within 152 ms. The 100-agent steady workload had zero page or Teams
failures. Both steady workloads ran for 120 seconds.

Two more runs passed on the same Intel Xeon model. The worst serial
response across all three was 157 ms, and the highest burst page p95 was
1.50 seconds. An earlier build on AMD EPYC 7763 met the steady gate and
completed 46 of 100 burst pages within two seconds.
[Earlier AMD run](https://github.com/Daybreak-AI-Labs/MVW-Second-Shift/actions/runs/45548121662/job/138985528161)

The one-hour workload scheduled 2,000 synthetic recorders to poll every
five seconds and hand over activity every 30 seconds. The hosted output
reports 1,440,000 scheduled instruction polls, while the cadence yields
720,000. The poll totals remain unverified.

| Recorder operation | Scheduled | Attempted | Completed successfully | Devices with successes | P95 |
| --- | ---: | ---: | ---: | ---: | ---: |
| Recorder hand-over | 238,000 | 137,629 | 51,835 | 2,000 | 7,465 ms |

The app returned 85,660 capacity refusals. The driver canceled 134
remaining attempts at the deadline and left 100,371 hand-overs
unattempted.

[One-hour recorder run](https://github.com/Daybreak-AI-Labs/MVW-Second-Shift/actions/runs/45547283337/job/138979818081)

### Recorder throughput follow-up

These runs use the same app limit of 4 vCPU and 8 GiB, four workers, eight
connections per database pool, 2,000 synthetic recorders, and 20,000 saved
people. PostgreSQL is capped at 2 vCPU and 8 GiB. The driver schedules
instruction polls every five seconds and hand-overs every 30 seconds. It
exercises both endpoints under load, including sending a scheduled hand-over
when the associated poll fails. A recorder follows its own fail-closed
behavior when it cannot read instructions.

| 90-second run | Successful polls | Successful hand-overs | Poll p95 | Hand-over p95 |
| --- | ---: | ---: | ---: | ---: |
| Round 4 baseline | 7,236/36,000 | 536/4,000 | 13.23 s | 10.50 s |
| Recorder changes | 14,427/36,000 | 3,782/4,000 | 5.26 s | 8.56 s |

Hand-over success rose from 13.4% to 94.6% in this workload. Poll success
rose from 20.1% to 40.1%. The p95s include failed attempts. The workflow
checks that reported counts agree with the configured schedule.
[Capped baseline](https://github.com/Daybreak-AI-Labs/MVW-Second-Shift/actions/runs/45578940661/job/139083787047) ·
[Capped recorder changes](https://github.com/Daybreak-AI-Labs/MVW-Second-Shift/actions/runs/45580352091/job/139088544324)

In the five-minute run, 13,833 of 18,000 scheduled hand-overs succeeded
(76.9%), and all 2,000 devices delivered a batch. The hand-over p95 was
11.84 seconds. Only 14,640 of 120,000 instruction polls succeeded (12.2%).
The app remains capacity-limited at this request rate.
[Five-minute run](https://github.com/Daybreak-AI-Labs/MVW-Second-Shift/actions/runs/45580352091/job/139088544668)

The paired browser and agent run also passed. The slowest serial request
was 151 ms, all 100 burst pages finished under two seconds, and all 2,000
steady pages finished under one second with zero page or Teams failures.
[Paired browser and agent run](https://github.com/Daybreak-AI-Labs/MVW-Second-Shift/actions/runs/45580352091/job/139088544754)

### Browser traffic with live agents

The benchmark's `--mixed-live` scenario uses 20,000 saved people.
In the measured burst, 100 signed-in users open Home, Outside agents or
Approvals while 25 agents start live runs, screen an action, poll a bound
approval, send a heartbeat and finish. One separate Teams card receives a
decision during the burst. The load driver checks response statuses,
approval bindings and successful completion of all 25 agent workflows.

The browser profile identified governed-record reads on Home opening a new
PostgreSQL connection each time. The Azure service policy puts those reads
in the same bounded pool as named records. Live-run and approval polling
handlers use the dashboard's existing database pool and dispatch blocking
work to workers. Home ranks its visible pending approvals before formatting
the five it displays. The three benchmark pages read visibility once per
request, and Teams builds the current card after recording a vote.

The paired run used the same AMD EPYC 7763 GitHub runner for both revisions,
4 vCPU and 8 GiB for the app, and 2 vCPU and 8 GiB for PostgreSQL. Both revisions
completed all 25 live workflows with zero browser, agent or Teams errors.

| Operation | Baseline p95 | New p95 |
| --- | ---: | ---: |
| Home | 5,683 ms | 4,117 ms |
| Outside agents | 5,682 ms | 4,025 ms |
| Approvals | 5,407 ms | 3,988 ms |
| Start live run | 3,757 ms | 1,837 ms |
| Screen | 1,199 ms | 534 ms |
| Approval poll | 1,310 ms | 451 ms |
| Heartbeat | 1,868 ms | 513 ms |
| Finish live run | 1,678 ms | 889 ms |
| Teams card (one request) | 1,746 ms | 3,220 ms |

Pages finishing within two seconds rose from 38 of 100 to 51 of 100.
This mixed burst still queues page work. The Teams request had a single
sample per revision and started with the browser and agent requests.
[Paired browser and live-agent benchmark](https://github.com/Daybreak-AI-Labs/MVW-Second-Shift/actions/runs/45587134033/job/139111485206)

The separate Round 4 workload passed on Intel Xeon 6975P-C. The slowest
serial request was 141 ms. All 100 burst pages finished within two seconds
and all 2,000 steady pages finished within one second, with no page or Teams
failures. The 100-agent burst completed after bounded retries. With 500
simultaneous arrivals, page p95 reached 4.32 seconds and 259 of 500 pages
finished within two seconds. [Round 4 workload](https://github.com/Daybreak-AI-Labs/MVW-Second-Shift/actions/runs/45587134033/job/139111485959)

The first revision of this work missed the serial and 100-person burst
targets on AMD EPYC 7763. In that run 84 of 100 pages finished within two
seconds and the slowest Teams request took 205 ms.
[Earlier Round 4 workload](https://github.com/Daybreak-AI-Labs/MVW-Second-Shift/actions/runs/45585493052/job/139105897794)

### Simultaneous arrivals after reducing request overhead

The browser admission and response middleware now pass requests and bodies
directly through ASGI. Authenticated external integrations still use bounded
body reads. Browser verification and workspace selection share a worker
dispatch, and every request still checks its current authority. PostgreSQL
clears the pooled tenant setting in one statement and verifies the current
governed-record catalog in one snapshot.

Each comparison used the same runner and database limits for both revisions.
The app used 4 vCPU, 8 GiB and four workers, with PostgreSQL capped at 2 vCPU
and 8 GiB. Both revisions handled 25 live agents and one Teams decision with
zero errors in each comparison.

| Simultaneous arrivals | Measure | Baseline | Revised |
| --- | --- | ---: | ---: |
| 100 | Slowest page p95 | 1.89 s | 1.90 s |
| 100 | Pages under two seconds | 100 / 100 | 100 / 100 |
| 100 | Teams card (one request) | 1.45 s | 558 ms |
| 500 | Home p95 | 7.97 s | 6.12 s |
| 500 | Outside agents p95 | 7.92 s | 6.10 s |
| 500 | Approvals p95 | 7.86 s | 6.14 s |
| 500 | Pages under two seconds | 111 / 500 | 101 / 500 |
| 500 | Start live run p95 | 2.31 s | 1.89 s |
| 500 | Teams card (one request) | 2.64 s | 1.18 s |

The 500-person burst had a shorter tail and fewer pages in the first two
seconds. Screening, approval polling and heartbeat p95 rose in that burst.
The single Teams sample per run cannot establish a percentile.
[100-person comparison](https://github.com/Daybreak-AI-Labs/MVW-Second-Shift/actions/runs/45590301770/job/139122590551) ·
[500-person comparison](https://github.com/Daybreak-AI-Labs/MVW-Second-Shift/actions/runs/45590301770/job/139122590124)

### Shared-workspace PostgreSQL diagnostics

The stock release benchmark checks that Docker enforces separate limits.
It refused to run in the Cloud workspace, where the app, PostgreSQL and
the load generator share a four-CPU and 16 GiB limit on an Intel Xeon
Platinum 8573C. The diagnostic reused the same HTTP workload, 20,000
synthetic accounts, four app workers, pool size eight and PostgreSQL 16 on
loopback. The Round 4 release gates still need verification with the
deployment resource limits in effect.

On `a708205`, a 100-arrival phase trace with 25 enrolled agents measured
884 ms median in the page queue, 330 ms median from admission through
response start, and 0.42 ms median for response delivery. Queue p95 was
1,810 ms and delivery p95 was 7.8 ms. The p95 share of server time spent
delivering responses was below one percent. This pass reduced work inside
the existing admission limit.

Home and Outside agents read the PostgreSQL trust registry and roster in
one statement. The roster API counts the same records it returns. Approval
cards reuse the caller's own-request policy result for the explanation
and progress text. Approval list and count endpoints use the existing
batch permission check for governance records and individual checks for
private approvals.

| Shared-workspace workload | Baseline | With fewer repeated reads |
| --- | ---: | ---: |
| Slowest serial page or agent call | 132 ms | 146 ms |
| Slowest serial Teams decision | 276 ms | 341 ms |
| 100 simultaneous arrivals, slowest page p95 | 2,224 ms | 2,135 ms |
| 100 simultaneous arrivals, pages under two seconds | 89 / 100 | 93 / 100 |
| 500 active people and 100 agents, slowest page p95 | 154 ms | 133 ms |
| 500 active people and 100 agents, pages under one second | 2,000 / 2,000 | 2,000 / 2,000 |
| 500 simultaneous arrivals, slowest page p95 | 7,570 ms | 7,329 ms |
| 500 simultaneous arrivals, pages under two seconds | 112 / 500 | 127 / 500 |

Both runs completed every page and Teams request in the table. Each run
used four serial samples per operation. In the separate 100-agent gateway
burst, the baseline recorded 12 capacity errors and the candidate recorded
14 after retries. The 100-arrival and serial Teams checks still missed
their limits in the shared workspace.

In a separate 500-arrival mixed burst with 25 live agents, the slowest page
p95 went from 10,629 to 10,034 ms. Pages under two seconds went from 43 to
30 out of 500. Both runs completed all 25 live agent workflows and the
single Teams decision with zero request failures.

A separate 100-arrival probe held the software revision and 25-agent
fixture constant. With eight render slots per worker, 83 pages finished
under two seconds and the highest page p95 was 2,286 ms. With four slots,
100 pages finished under two seconds and the highest page p95 was
1,692 ms. The four workers handled 5, 22, 28 and 45 requests in the first
run and 11, 21, 32 and 36 in the second.

At 500 simultaneous arrivals with 25 live agents, the four-slot trial
lowered render p95 from 960 to 528 ms and raised the slowest page p95 from
10,404 to 11,198 ms. The number of pages finishing under two seconds fell
from 53 to 42. Both runs completed all live workflows. The busiest worker
handled 213 requests with eight slots and 233 with four. The four-slot
setting remains experimental. Check per-worker readiness and compare fresh
connections with keepalive reuse before changing admission.

### Worker readiness and connection distribution

The load driver now hands Uvicorn the actual bound loopback TCP socket.
Uvicorn starts listening after application startup. The previous driver
opened the TCP file descriptor as a Unix socket and listened before startup.
On the local IPv4 test, the old driver and the production multi-worker bind
both accepted connections with TCP_NODELAY disabled. Turning the option on
for the production-style listener enabled it on the accepted socket.

For the following diagnostics, each of the four workers answered readiness
and served a signed request to Home, Outside agents and Approvals before the
timed wave. The probe tracked the accepting worker and whether its connection
was reused. All runs used PostgreSQL 16, 20,000 synthetic accounts, a pool of
eight, eight page slots per worker and 25 synthetic agents. The native host
arm used the production listen backlog of 2,048. The descriptor and
per-worker listener arms used the benchmark backlog of 4,096. These runs
share the same four-CPU workspace limit described above.

| 100 simultaneous arrivals | Slowest page p95 | Pages under two seconds | Requests on reused connections |
| --- | ---: | ---: | ---: |
| Production-style shared listener, fresh connections, two runs | 1,510–1,523 ms | 100 / 100 in each run | 0 |
| One listener per worker, fresh connections, two runs | 1,341–1,415 ms | 100 / 100 in each run | 0 |
| Production-style shared listener, keepalive, two runs | 1,491–2,123 ms | 93–100 / 100 | 32 in each run |
| One listener per worker, keepalive | 1,217 ms | 100 / 100 | 32 |
| Shared listener, fresh connections, TCP_NODELAY enabled | 1,470 ms | 100 / 100 | 0 |
| Historical descriptor path, fresh connections | 1,363 ms | 100 / 100 | 0 |

The busiest worker received 36–37 fresh connections in the two native
shared-listener runs and 35 in each per-worker run. The two shared-listener
keepalive runs had the same reuse count and different latency outcomes.
The TCP_NODELAY result was close to the other fresh-connection results.

| 500 simultaneous arrivals with 25 live agents | Slowest page p95 | Pages under two seconds | Busiest worker |
| --- | ---: | ---: | ---: |
| Production-style shared listener, fresh connections | 8,642 ms | 61 / 500 | 188 |
| One listener per worker, fresh connections | 8,037 ms | 74 / 500 | 133 |
| Production-style shared listener, keepalive, two runs | 8,651–11,092 ms | 69–70 / 500 | 189–315 |
| One listener per worker, keepalive, two runs | 7,369–8,379 ms | 70–77 / 500 | 138–140 |

Each mixed run completed all 25 live agent workflows and the Teams decision.
Each keepalive run reused seven connections, so most page requests still
opened their own connection. Separate listeners made worker assignment
more even and lowered the tail in both keepalive comparisons. The largest
shared-listener queue p95 was 10,403 ms, and the largest per-worker queue
p95 was 7,777 ms.

The per-worker listener remains experimental. A loopback smoke using
Uvicorn 0.54's stock supervisor and custom loop factory confirmed that
replacement workers began listening before the old workers retired. It
also verified that failed startup left the port closed and shutdown
closed the workers' sockets. The stock parent returned exit code zero for
the worker startup failure. Before adoption, verify failure reporting,
timer ownership, deployment address and proxy behavior, and the sustained
workload with the deployment resource limits in effect.

### Opt-in listeners on the dashboard launcher

The per-worker listener option runs through the same dashboard command and
deployment lease as the shared listener. The matched PostgreSQL trials
started both modes through the real launcher. Each used 20,000 synthetic
people, four ready workers, a pool size of eight and eight page slots per
worker. TCP_NODELAY was disabled on accepted sockets in both modes.
PostgreSQL, the launcher and the load generator shared four CPUs.
[Local trial setup](deploy-azure.md#try-the-per-worker-listener-on-a-local-deployment).

| Local workload | Shared listener | Per-worker listeners |
| --- | ---: | ---: |
| 100 arrivals, slowest page p95 | 1,311 ms | 1,296 ms |
| 100 arrivals, pages under two seconds | 100 / 100 | 100 / 100 |
| 500 arrivals with 25 live agents, slowest page p95 across two runs | 11,250–11,703 ms | 8,113–8,371 ms |
| Same mixed burst, pages under two seconds | 67–70 / 500 | 64–68 / 500 |
| Busiest worker in a mixed burst | 297–346 pages | 131–136 pages |
| 500 active people and 100 agents, slowest page p95 | 126 ms | 85 ms |
| Same steady workload, pages under one second | 2,000 / 2,000 | 2,000 / 2,000 |
| Same steady workload, agent screen p95 | 163 ms | 95 ms |
| Same steady workload, agent run report p95 | 279 ms | 157 ms |
| Same steady workload, Teams decision p95 | 848 ms | 538 ms |
| Serial workload, slowest page p95 | 92 ms | 92 ms |
| Serial workload, agent screen p95 | 152 ms | 148 ms |
| Serial workload, agent run report p95 | 132 ms | 168 ms |
| Serial workload, Teams decision p95 | 309 ms | 352 ms |

The mixed bursts alternated launch mode. All four runs completed 25 live
agent workflows and a Teams decision. The results show a shorter queue tail
from more even worker assignment. The two-second counts for the mixed burst
varied across runs. Each 120-second steady run completed every page, 400
screens, 400 run reports and ten Teams decisions with zero errors. The
serial run in each mode took four samples of each action. Every page,
agent screen and run report finished under 200 ms. All four Teams decisions
in each mode exceeded 200 ms. Release verification needs to repeat the
measurements with the deployment's separate resource limits.

### Serial Teams decisions

The serial comparison used the shared listener with four ready workers and
the existing signed Teams test connector. Each run made 24 medium-risk
rejections, interleaved with the existing serial pages, agent screens and run
reports. PostgreSQL enforced row-level security and used encryption at rest.
The app, PostgreSQL and the driver shared four CPUs.

Before the changes, a rejection made 58 outer PostgreSQL transactions.
Median total transaction time was 230 ms and median server response time
was 288 ms. Signing and appending the two audit records took 7 ms at the
median. The factory callback opened a new
PostgreSQL model to check whether the approval was for a factory release.
It now uses the open model for the exact read. An approval's audit task link,
summary and self-approval flag use one fresh row. Exact PostgreSQL reads and
locked review still decode all three encrypted fields and resolve their
shared key once per row.

| Serial operation | Baseline p95 | Updated p95 | Instrumented baseline p95 | Instrumented updated p95 |
| --- | ---: | ---: | ---: | ---: |
| Home | 132 ms | 97 ms | 228 ms | 96 ms |
| Outside agents | 113 ms | 91 ms | 100 ms | 92 ms |
| Approvals | 175 ms | 87 ms | 158 ms | 96 ms |
| Agent screen | 112 ms | 88 ms | 151 ms | 92 ms |
| Agent run report | 192 ms | 144 ms | 360 ms | 172 ms |
| Teams decision | 500 ms | 172 ms | 520 ms | 228 ms |

The baseline was `3248956`. The updated run finished all 144 calls under
200 ms. The longest serial call was a 180 ms run report. The instrumented
updated run finished 22 of 24 Teams decisions and 23 of 24 run reports
under 200 ms. The transaction count dropped from 58 to 19 per decision,
and median server response fell from 288 ms to 106 ms. The run with only the
exact approval and audit read changes still took 57 transactions and missed
200 ms for every Teams decision. All six runs completed without errors. The
serial gate still needs a repeatable pass with the deployment's resource
limits.

### Page admission under a 500-person burst

This trial used four native per-worker listeners, 20,000 synthetic accounts,
25 live agent workflows and one Teams decision. The app, database and load
driver shared four CPUs. Each browser slot covers the current permission
checks and page render.

| Display slots per worker | Slowest page p95 | Queue p95 | Render p95 | Pages under two seconds |
| ---: | ---: | ---: | ---: | ---: |
| 8 | 8.08 s | 7.54 s | 817 ms | 54 / 500 |
| 12 | 10.21 s | 8.94 s | 1,570 ms | 30 / 500 |
| 16 | 8.60 s | 7.45 s | 1,415 ms | 64 / 500 |

All three runs completed the live workflows and the Teams decision with zero
errors. Raising admission increased the time an admitted request needed to
render. That release kept the eight-slot limit.

### Text validation and worker sockets

The opt-in worker TCP sockets identify themselves as TCP so that the
asyncio transport enables `TCP_NODELAY` on the accepted connection. The
transport-only mixed run observed the option on all 500 accepted sockets.
Its slowest page p95 was 8.26 seconds, and 67 pages completed under two
seconds. The unlistened parent socket keeps the original protocol metadata.

The card validator checks printable text and lowercase digests with bulk
string operations. It still strips controls, preserves the command spacing
that reviewers see and calls the same redaction and card-integrity checks.
The trust registry uses a compiled search for the same ASCII controls in
its credential fields. The length, type and whitespace rules still apply.

| Eight-slot mixed burst | Baseline p95 | Updated p95 | Baseline pages under 2 s | Updated pages under 2 s |
| --- | ---: | ---: | ---: | ---: |
| First pair | 8.08 s | 11.45 s | 54 / 500 | 29 / 500 |
| Second pair | 10.74 s | 8.29 s | 41 / 500 | 66 / 500 |

Every burst completed its 25 live-agent workflows and one Teams decision
with zero errors. The baseline varied by 2.66 seconds and the pairs moved
in opposite directions. The 500-arrival latency item remains open.

With the updated code, all 100 pages in the separate arrival burst finished
under two seconds. Home had the slowest p95 at 1.61 seconds. The steady run
with 500 active people and 100 agents completed all 2,000 pages under one
second, with a slowest page p95 of 93 ms. The same 120-second run returned
400 screens, 400 run reports and ten Teams decisions without errors.

The serial comparison held the per-worker listener topology constant and
changed only the worker's TCP protocol metadata. The median across twelve
Home samples fell from 94 to 38 ms, Outside agents from 80 to 33 ms and
Approvals from 76 to 28 ms. With the socket change, all 72 measured serial
calls took less than 200 ms. The longest was a 145 ms Teams decision.
The fully updated run also finished all 72 calls below 200 ms, with one
178 ms Teams decision as the longest.

In a separate local timing of the validation code, 26 cards took
3.48–3.50 ms before the change and 3.02–3.22 ms after it. Reading 25 trust
entries took 0.29–0.32 ms before and 0.17–0.18 ms after. Each value is a
median over five batches of 20 iterations. These checks used synthetic
records and isolated the code from I/O.

### Signed page snapshots

The PostgreSQL display requests for Home, Outside agents and Approvals read
the role records, their presence markers and the page visibility record in
one statement. Each request opens a current read. The strict visibility
path makes its own read. Home also uses the enrollment dates from its current
roster snapshot when it checks drift. If the roster cannot be read, drift
still reads the enrollment record independently and names entries by ID.

Both mixed bursts used 500 simultaneous page requests, 25 live agents, one
Teams decision, four per-worker listeners and eight display slots per
worker. The app, PostgreSQL and load driver shared four CPUs. The baseline
was `892cf32`. Each run finished the agent workflows and Teams decision with
zero errors.

| Local mixed burst | Baseline slowest page p95 | Updated slowest page p95 | Baseline pages under 2 s | Updated pages under 2 s |
| --- | ---: | ---: | ---: | ---: |
| Ordinary | 7.99 s | 7.51 s | 67 / 500 | 70 / 500 |
| With named-record tracing | 8.48 s | 8.08 s | 49 / 500 | 70 / 500 |

The tracing run sampled 13 requests per page. Named-record database leases
fell from seven to five on Home, five to four on Outside agents, and three
to two on Approvals. Every sampled page used the combined role and visibility
statement. Each sampled Home read the enrollment sidecar once. Queue p95
fell by 264–379 ms across the two comparisons. The 500-person simultaneous
arrival latency item remains open.

The updated build completed all 100 pages under two seconds in the separate
arrival run. Its slowest page p95 was 1.13 seconds. With 500 active people
and 100 agents, all 2,000 pages completed within one second and the slowest
page p95 was 78 ms. The steady run also completed 400 screens, 400 run
reports and ten Teams decisions with zero errors.

All 72 calls in the serial run finished under 200 ms. The longest was a
172 ms Teams decision. The local app, database and load driver shared CPU,
so the deployment release gates still require separate resource limits.

### Signed session and revocation reads

A registered browser session on PostgreSQL reads the exact session and its
principal's revocation epoch in one statement. Both records are read in the
installation's scope. When the epoch store has yet to import its legacy data,
the app releases the connection, runs the existing import and reads both
records again. Unreadable state denies admission.

The trace sampled 13 successful signed requests on each of Home, Outside
agents and Approvals. Each of the 39 baseline requests leased two
connections for cookie admission and ran separate epoch and session reads.
Each of the 39 updated requests leased one connection and ran the combined
read. No sampled request needed a session activity update. In these runs,
median cookie admission took 69 ms before the change and 53 ms after it.
The benchmark mostly exercised absent epochs in an initialized store.
The PostgreSQL tests covered existing epochs and both kinds of revocation.

Each simultaneous stress run used 500 page requests, 25 live agents, one
local Teams fixture decision, four native per-worker listeners and eight
page slots per worker. The app, database and load driver shared a four-CPU
quota. The baseline was `7e87a9d`. Each run completed the agent workflows
and Teams decision with zero errors.

| Local mixed burst | Baseline slowest page p95 | Updated slowest page p95 | Baseline pages under 2 s | Updated pages under 2 s |
| --- | ---: | ---: | ---: | ---: |
| Ordinary, updated run first | 8.10 s | 7.92 s | 58 / 500 | 63 / 500 |
| With cookie tracing, baseline run first | 7.97 s | 8.01 s | 63 / 500 | 57 / 500 |

Other baseline runs ranged from 7.72 to 11.95 seconds at the slowest page
p95. The two paired results show no repeatable change in that measure. Both
updated runs had more than seven seconds of queue time at p95. The
500-arrival latency item remains open.

In the separate 100-arrival run, all 100 pages finished under two seconds
and the slowest page p95 was 1.71 seconds. With 500 active people and 100
agents, all 2,000 pages finished under one second and the slowest page p95
was 99 ms. That 120-second run also completed 400 screens, 400 run reports
and ten local Teams fixture decisions with zero errors.

All 72 serial calls took less than 200 ms. The longest was a 177 ms Teams
decision. The 100-arrival, steady and serial checks used shared host
resources. They need a release repeat with the app and database resource
limits from the Round 4 handoff.

### Compression on signed pages

Two matched pairs on `a37a2cc` compared gzip levels 6 and 1 on Home, Outside
agents and Approvals. Each arm used 500 simultaneous signed page requests,
25 live-agent workflows, one local Teams fixture decision, four native
per-worker listeners and eight display slots per worker. The app,
PostgreSQL and client shared a four-CPU quota. All arms completed the agent
and Teams workflows with zero errors.

| Trial | Level 6 slowest page p95 | Level 1 slowest page p95 | Level 6 pages under 2 s | Level 1 pages under 2 s |
| --- | ---: | ---: | ---: | ---: |
| Level 6 first | 8.18 s | 8.09 s | 65 / 500 | 72 / 500 |
| Level 1 first | 7.59 s | 8.60 s | 77 / 500 | 70 / 500 |

Each arm sampled 13 responses per page. Median compressor thread CPU fell
from 1.32–1.50 ms at level 6 to 0.65–0.67 ms at level 1. All sampled bodies
were compressed inline. Uncompressed body sizes stayed within 0.2% across
runs. Level 1 increased combined compressed bytes by about 18% in both
pairs. Page admission queue p95 ranged from 6.94 to 7.91 seconds. The two
pairs moved in opposite directions for page p95, so the app keeps level 6.

The earlier 5.19-second p95 came from the hosted mixed HTTP workload. The
historical runs used separate app and database resource limits. Retest
under those limits for a direct comparison. [Hosted workload report](https://github.com/Daybreak-AI-Labs/MVW-Second-Shift/actions/runs/45883132124/job/140127136028)

### Display worker timing

The same local mixed workload recorded 500 complete page responses. The
display admission queue reached 7.07 seconds at p95. A trace of 39 requests
recorded five worker handoffs per request and 195 PostgreSQL checkouts
across the sample.

| Per-request duration | Median | p95 |
| --- | ---: | ---: |
| Time to enter a display slot | 4,292 ms | 7,091 ms |
| Worker dispatch | 64 ms | 152 ms |
| Work inside the worker | 313 ms | 524 ms |
| CPU time inside the worker | 26 ms | 40 ms |
| Time to resume after the worker finishes | 52 ms | 136 ms |
| PostgreSQL checkout | 0.11 ms | 18.46 ms |

CPU and checkout time are included in worker duration. The AnyIO
acquisition measurement includes an event-loop checkpoint. Only two of
195 submissions observed all 16 thread tokens in use at submission. The
workspace policy handoff took 17 ms at the median. Page visibility took
21 ms. Each duration includes dispatch and return.

### Combined workspace and visibility checks

The three display GETs now run workspace policy and page visibility in
one worker call, in that order. The request verifies identity first and
pins the tenant in its own task. Browser mutations still
check their expected workspace before page visibility.

| 500-arrival trial | Baseline slowest page p95 | Updated slowest page p95 | Baseline pages under 2 s | Updated pages under 2 s |
| --- | ---: | ---: | ---: | ---: |
| Baseline first | 10.38 s | 7.34 s | 64 / 500 | 83 / 500 |
| Updated first | 7.75 s | 8.35 s | 67 / 500 | 62 / 500 |
| With worker timing, baseline first | 10.29 s | 8.21 s | 25 / 500 | 54 / 500 |

All arms completed 25 live-agent workflows and one local Teams fixture
decision without errors. Each traced arm sampled 39 requests across the
three pages. Worker handoffs fell from five to four on every sampled
request. The median dispatch and return time for the two checks fell
from 39.43 to 20.70 ms. Both arms used 195 PostgreSQL checkouts across the
sample. The traced pair showed less worker handoff time for the checks.
The mixed page p95 results keep the 500-arrival latency item open.

The updated build finished all 100 pages under two seconds in the separate
arrival test, with a slowest page p95 of 1.25 seconds. With 500 active people
and 100 agents, all 2,000 pages finished within one second and the slowest
page p95 was 124 ms. The same run completed 400 screens, 400 run reports
and ten local Teams fixture decisions without errors.

All 72 serial calls took less than 200 ms. The longest was a 178 ms Teams
fixture decision. These local checks shared CPU and memory across the app,
database and load driver. The release comparison needs the documented app
and database resource limits.

### Signed Chromium navigation

A separate read-only diagnostic on `a37a2cc` used six simultaneous signed
Chromium contexts, with three saved agents and one pending approval.
Each page had 24 timed requests per transport. All 144 observations
completed successfully.

| Page | HTTP document p95 | Chromium response start p95 | Chromium load p95 | Chromium first contentful paint p95 |
| --- | ---: | ---: | ---: | ---: |
| Home | 118 ms | 384 ms | 1,039 ms | 1,808 ms |
| Outside agents | 98 ms | 209 ms | 1,074 ms | 1,672 ms |
| Approvals | 140 ms | 330 ms | 835 ms | 1,788 ms |

Chromium body transfer finished within 14 ms at p95 on all three pages.
The two Chromium blocks recorded 66 and 63 CPU throttle periods while
the browser, app and database shared the Cloud quota. Interpret these
numbers as a local browser diagnostic with live rendering and asset loading.

### Home record reads and approval card validation

Four signed requests per page on `035325a` profiled time inside the
synchronous display handler. Median wall time was 40.28 ms for Home,
22.81 ms for Outside agents and 37.75 ms for Approvals. On Home, the roster
read took 4.43 ms at the median and the separate drift record read took
1.92 ms. On Approvals, decoding 26 displayed cards took 9.45 ms at the
median and involved 130 calls to the digest function.
The concurrent profiling run returned workload errors. The serial
profiles and the timed burst comparisons completed in separate runs.

On PostgreSQL, Home now reads its managed trust, enrollment and drift
records in one statement. The renderer validates the roster and drift
independently and falls back to separate reads if the combined read fails.
The resulting roster is shared only within that request. An absent drift
record shows no findings, and a corrupt record reports the failure in its
own section.

Approval card decoding now computes one binding digest per card. The
whole-card binding check, field validation and individual version and
budget section scans still apply. This removes 104 discarded section
hashes from a page with 26 cards.

The mixed burst used 500 simultaneous page arrivals, 25 live agents, and
one local Teams fixture decision. Four native workers shared a four-CPU
quota with PostgreSQL and the driver. All four runs completed every
workflow and returned every page.

| Trial | Baseline slowest page p95 | Updated slowest page p95 | Baseline pages under 2 s | Updated pages under 2 s |
| --- | ---: | ---: | ---: | ---: |
| Baseline first | 7.36 s | 7.46 s | 76 / 500 | 56 / 500 |
| Updated first, with named-record timing | 7.35 s | 7.47 s | 77 / 500 | 82 / 500 |

All 13 sampled Home requests on each build returned 200. The roster and
drift reads were separate on the baseline and combined on the updated
build. The count of named-record leases per sampled Home request fell from
four to three. Median admitted Home render time moved from 523 to 515 ms
in the first pair and 520 to 510 ms in the reverse pair. Slowest page p95
increased by 100 and 120 ms in the two comparisons.

The isolated 26-card review used 2.70 and 2.95 ms of median process CPU on
the baseline, and 2.57 and 2.66 ms on the updated build. The measured
reduction was 0.13 and 0.29 ms per review. The 500-arrival latency item
remains open.

### Four display slots per worker

The current launcher was tested with four and eight display slots per
worker in each listener mode. Each trial used the same candidate
application, 500 signed page arrivals, 25 live agents and one local
Teams fixture decision. Four app workers shared the four-CPU quota
with PostgreSQL and the driver.

| Listener and trial order | Eight slots slowest page p95 | Four slots slowest page p95 | Eight slots pages under 2 s | Four slots pages under 2 s |
| --- | ---: | ---: | ---: | ---: |
| Per-worker, eight first | 7.04 s | 6.73 s | 72 / 500 | 75 / 500 |
| Per-worker, four first | 7.08 s | 6.78 s | 79 / 500 | 73 / 500 |
| Shared, eight first | 14.08 s | 9.82 s | 76 / 500 | 82 / 500 |
| Shared, four first | 9.94 s | 8.83 s | 83 / 500 | 79 / 500 |

With per-worker listeners, admitted render p95 fell from 697–700 ms
to 404–415 ms. The busiest worker in those runs received 128–137 page
requests. The shared listener assigned 239–306 pages to its busiest
worker, so the shared results have more variation from distribution.
Every run completed all pages, agent workflows and the Teams decision.

The dashboard now admits four of the measured display requests per
worker. This covers Home, Outside agents and Approvals and keeps the
slot held through response delivery. The 5.19-second hosted burst
comparison still needs the deployment resource limits.

With the four-slot limit in the release source, both launch modes
completed all 100 arrivals within two seconds. The slowest page p95
was 1.00 seconds with per-worker listeners and 1.14 seconds with the
shared listener.

With 500 active people and 100 agents, the per-worker run completed
all 2,000 pages within one second. The slowest page p95 was 84 ms. The
same run completed 400 screens, 400 run reports, and ten local Teams
fixture decisions without errors.

All 72 serial calls took less than 200 ms. The longest was a 157 ms
Teams fixture decision. These three timing checks used the shared host;
the resource-capped release check remains open.

### Connection acceptance on the shared listener

The default launcher was tested on `36df6f5` with four workers sharing
one loopback listening socket. Each mixed burst brought in 500 signed
page requests, 25 live-agent workflows and one local Teams decision.
The dashboard, PostgreSQL and the load driver shared four CPUs. Each
worker used four display slots and the kernel listen backlog stayed at
2,048. The experiment changed only how many connections the event loop
could accept in one readiness callback.

The first capped run ended in warm-up when repeated fresh connections
missed a signed route on one worker. The timing runs each verified
readiness and all three signed pages on one connection per worker, then
closed those connections before the usual 32-connection warm-up. Both
matched pairs used the same warm-up, instrumentation and traffic.

| Run order | Accepts per callback | Busiest worker | Slowest page p95 | Page queue p95 | Pages under 2 s |
| --- | ---: | ---: | ---: | ---: | ---: |
| First pair, stock | 2,048 | 229 / 500 | 7.96 s | 7.53 s | 73 / 500 |
| First pair, cap | 16 | 207 / 500 | 7.77 s | 7.39 s | 68 / 500 |
| Second pair, cap | 16 | 340 / 500 | 10.17 s | 9.61 s | 72 / 500 |
| Second pair, stock | 2,048 | 212 / 500 | 7.52 s | 7.13 s | 81 / 500 |
| Tighter cap follow-up | 4 | 266 / 500 | 8.51 s | 8.01 s | 69 / 500 |

All runs completed every page, agent workflow and Teams decision. Seven
timed page requests reused a connection in each run. Admitted render
p95 stayed between 382 and 436 ms. The cap of 16 cut slowest page p95 by
195 ms in the first pair and added 2.65 seconds in the second. The cap of
four also trailed both stock runs. The experiment rules out these caps
as a reliable way to distribute the burst, so the dashboard keeps the
stock accept behavior. The hosted 5.19-second comparison still needs the
separate application and PostgreSQL resource budgets.

### Policy checks before rendering

Home, Outside agents and Approvals now run the workspace, MFA and visibility
checks at the start of the same worker call that renders each page. Identity
verification and tenant binding still finish first. Outside agents reads its
optional query filters after those checks. The trace verified one policy
database checkout and both policy checks on every sampled request. It sampled
13 signed requests per page in each arm. Each request used three worker calls
with the change and four on `f88dcbd`.

Each burst used 500 simultaneous signed page requests, 25 live-agent workflows,
one local Teams decision and four per-worker listeners with four display slots
each. The dashboard, PostgreSQL and the driver shared four CPUs. Every page,
agent workflow and Teams decision completed in all four runs.

| Pair and run order | Home p95 | Outside agents p95 | Approvals p95 | Page queue p95 | Pages under 2 s |
| --- | ---: | ---: | ---: | ---: | ---: |
| First pair, baseline | 6.86 s | 6.86 s | 7.00 s | 6.61 s | 63 / 500 |
| First pair, combined | 6.35 s | 6.29 s | 6.39 s | 5.93 s | 99 / 500 |
| Second pair, combined | 6.09 s | 5.87 s | 6.03 s | 5.67 s | 78 / 500 |
| Second pair, baseline | 6.17 s | 6.22 s | 6.19 s | 5.88 s | 87 / 500 |

The slowest page p95 fell by 609 ms in the first pair and 125 ms in the second.
Median time from page admission to response headers moved from 231 to 183 ms
and from 169 to 160 ms. The p95 of those sampled times moved from 404 to 432 ms
and from 418 to 394 ms. The hosted 5.19-second comparison still needs separate
application and database resource limits.

On the default shared listener, all 100 simultaneous pages finished within
1.01 seconds. The slowest page p95 was 994 ms. With 500 active people and 100
agents, all 2,000 pages finished within one second and the slowest page p95
was 81 ms. All 400 screens, 400 run reports and ten local Teams decisions
completed without errors. These checks shared the Cloud CPU quota.

The first serial run completed 71 of 72 calls under 200 ms. Each page and
agent call met the target. One Teams decision took 232 ms. In the matched
repeat on the default shared listener, the baseline reached 70 of 72 calls
under 200 ms, with two Teams decisions over the limit and a maximum of 229 ms.
The updated build completed all 72 calls under 200 ms, with a maximum of
184 ms on a Teams decision.

### Approval state after a Teams decision

Two serial traces on `7f6bbe2` sent 24 signed Teams rejections each through
the default shared listener with four ready workers. All 288 serial calls
succeeded. Forty-five of 48 Teams responses reached the client in under 200 ms.
The slowest client responses took 216 and 224 ms. Every Teams response in
those runs finished within 179 ms of ASGI entry. The
slowest client request in each run therefore spent at least 44 ms outside the
measured ASGI processing time. These traces leave the source of that time open.

Each signed decision opened 19 PostgreSQL transactions on the world model.
The response read approval status, ordered votes and pending audit deliveries
in three separate transactions. The updated PostgreSQL reader gets the
encrypted approval row, votes and audit count from one statement. The query
applies the approval's tenant scope and counts pending audits in the exact
audit tenant.

Two paired runs compared the updated query with `7f6bbe2`. Both orders
used the shared listener, the same six serial operations and 24 signed Teams
rejections in each arm. Every updated decision used one state transaction
and 17 world-model transactions overall, down from three and 19. Every
decision produced its signed audit records and one delivery receipt.

| Pair and run order | Approval-state median | Approval-state p95 | Teams client p95 | Teams under 200 ms |
| --- | ---: | ---: | ---: | ---: |
| First pair, baseline | 6.95 ms | 13.22 ms | 196.35 ms | 23 / 24 |
| First pair, combined | 3.80 ms | 6.35 ms | 196.61 ms | 23 / 24 |
| Second pair, combined | 3.82 ms | 5.27 ms | 148.11 ms | 23 / 24 |
| Second pair, baseline | 7.84 ms | 13.51 ms | 188.01 ms | 23 / 24 |

All 576 calls succeeded. Each build finished 46 of its 48 Teams decisions
under 200 ms at the client, with all 48 within that target in ASGI. The
approval-state read became faster in both pairs. End-to-end Teams latency
under the serial target still needs a repeatable pass.

The updated build on the default listener also completed 100 simultaneous
page requests under two seconds. The slowest page p95 was 1.11 seconds.
With 500 active people and 100 agents, all 2,000 pages finished within one
second and the slowest page p95 was 61 ms. All 400 screens, 400 run reports
and ten Teams decisions succeeded. The separate release serial run completed
all 72 calls under 200 ms, with a slowest Teams decision of 160 ms. These
runs shared the Cloud CPU quota.

### TCP write delay with a shared listener

Four runs on `625f053` paired signed Teams requests with their server
observations. They used the native four-worker shared listener, loopback
HTTP and the same six serial operations. Each run sent 24 signed Teams
decisions and completed every request. All four workers inherited the same
listening socket, and the 24 timed Teams decisions reused one connection
per run. In the enabled arms the probe set TCP_NODELAY on the parent socket
and verified that the accepted connection inherited it.

| Run order | Post-write p95 | Teams client median | Teams client p95 | Teams under 200 ms |
| --- | ---: | ---: | ---: | ---: |
| First pair, stock | 45.04 ms | 124.25 ms | 151.95 ms | 24 / 24 |
| First pair, enabled | 2.12 ms | 84.25 ms | 174.74 ms | 23 / 24 |
| Second pair, enabled | 0.85 ms | 83.84 ms | 126.38 ms | 24 / 24 |
| Second pair, stock | 44.19 ms | 124.11 ms | 164.15 ms | 24 / 24 |

Post-write time measures the interval from the final ASGI body write to
client completion. It includes delivery, scheduling and response checking.
The median Teams response reached the client about 40 ms sooner in both
pairs. The one 227 ms response in the enabled arm spent 218 ms before the
server sent headers. That request spent 149 ms in outer PostgreSQL transactions.

The updated Linux launcher uses Uvicorn's auto-selected HTTP protocol and
sets TCP_NODELAY before native HTTP handling on each accepted connection
in shared multi-worker mode. Another two pairs measured that production
path. The observer read the real socket option after the protocol ran.
Both builds had one listener with the option disabled on the parent and
on each of the four inherited descriptors. The updated workers enabled the
option on the accepted connections while retaining their TCP and peer
metadata. All four runs verified 24 signed Teams decisions with delivery receipts.

| Run order | Post-write p95 | Teams client median | Teams client p95 | Teams under 200 ms |
| --- | ---: | ---: | ---: | ---: |
| First pair, baseline | 47.11 ms | 131.99 ms | 168.06 ms | 23 / 24 |
| First pair, updated | 3.34 ms | 80.90 ms | 359.57 ms | 21 / 24 |
| Second pair, updated | 0.94 ms | 87.33 ms | 108.17 ms | 24 / 24 |
| Second pair, baseline | 46.05 ms | 128.06 ms | 164.08 ms | 23 / 24 |

Median page latency fell by 43–48 ms for Home, Outside agents and Approvals
across the two pairs. All 480 non-Teams calls completed under 200 ms. The
three updated Teams calls over 200 ms all spent more than 300 ms before
headers. One spent 235 ms in outer PostgreSQL transactions and another spent
235 ms syncing an audit file. The post-write wait fell in both comparisons.
The all-call serial target still needs a repeatable pass.

On the updated shared listener, all 100 simultaneous pages finished within
1.04 seconds and the slowest page p95 was 1.01 seconds. With 500 active
people and 100 agents, all 2,000 pages finished under one second. The
slowest page p95 was 89 ms. All 400 screens, 400 run reports and ten local
Teams decisions completed without errors. The separate release serial run
finished all 72 calls under 200 ms, with a slowest Teams call of 132 ms.
These checks shared the Cloud CPU quota.

The separate mixed burst used 500 simultaneous page requests, 25 live-agent
workflows and one Teams decision on the native shared listener. All four
runs completed every workflow and request without errors.

| Run order | Slowest page p95 | Page queue p95 | Busiest worker | Pages under 2 s |
| --- | ---: | ---: | ---: | ---: |
| First pair, baseline | 8.03 s | 7.72 s | 237 / 500 | 92 / 500 |
| First pair, updated | 11.01 s | 10.54 s | 367 / 500 | 85 / 500 |
| Second pair, updated | 8.45 s | 8.00 s | 268 / 500 | 86 / 500 |
| Second pair, baseline | 8.82 s | 8.24 s | 289 / 500 | 86 / 500 |

The mixed-burst p95 moved in opposite directions across the two pairs, along
with the busiest worker's share and page queue time. The 5.19-second hosted
comparison still needs the separate application and database resource limits.

### Exact approval reads and encryption posture

PostgreSQL exact approval reads previously checked the workspace's encryption
migration marker in a separate statement. The exact read now gets the approval
and any unknown marker in the same statement and the same snapshot. A missing
or foreign approval still returns the caller's workspace marker. A missing
marker is checked on the next read. A known positive marker continues to apply
before any approval field is decrypted.

The disposable PostgreSQL fixture alternated the old and combined reads on
one leased connection. The workspace used forced row security and an encrypted
approval. Each comparison used 128 adjacent pairs, with alternating order.

| Database transport | Separate statements median | Combined statement median | Median paired time saved | Faster pairs |
| --- | ---: | ---: | ---: | ---: |
| Direct loopback | 2.26 ms | 1.96 ms | 0.29 ms | 94 / 128 |
| Loopback with 1.5 ms added per direction | 22.47 ms | 17.87 ms | 4.39 ms | 119 / 128 |

A separate trial that pipelined the old statements added 0.20 ms to the median
paired read on direct loopback and 2.41 ms on the delayed connection. The
combined exact read uses the ordinary transaction. The regression test covers
an independently committed marker, an absent or foreign approval, a late
negative observation and reads inside an existing transaction.
[Exact approval regression tests](../tests/new/test_approvals_queue.py).

In a matched native four-worker run, each signed Teams decision made six
exact approval reads. Median total time for those reads fell from 23.46 to
20.21 ms. The trace counted six waits for the separate marker statement in
the baseline and zero with the combined statement. The signed vote and the
channel Activity entry each retained its own audit sync. Each of those syncs
finished within 7 ms in both runs.

| Serial operation | Baseline p95 | Updated p95 | Baseline calls under 200 ms | Updated calls under 200 ms |
| --- | ---: | ---: | ---: | ---: |
| Home | 92.72 ms | 45.22 ms | 24 / 24 | 24 / 24 |
| Outside agents | 62.93 ms | 36.57 ms | 24 / 24 | 24 / 24 |
| Approvals | 71.71 ms | 39.66 ms | 24 / 24 | 24 / 24 |
| Screen | 58.27 ms | 42.93 ms | 24 / 24 | 24 / 24 |
| Report run | 132.26 ms | 111.15 ms | 24 / 24 | 24 / 24 |
| Teams decision | 219.84 ms | 115.20 ms | 21 / 24 | 24 / 24 |

All 288 calls succeeded. The updated run's slowest call took 165 ms. Both
runs shared the Cloud CPU quota with PostgreSQL and the load driver.
Unrelated operations also ran faster on the shared host. The interleaved
test measures the effect of the query itself.

The mixed 500-arrival pair used the same shared listener and 25 live-agent
workflows per run. The busiest worker took 249 pages on the baseline and
280 on the updated build. All pages, agent workflows and Teams decisions
succeeded in both runs.

| 500 arrivals | Home p95 | Outside agents p95 | Approvals p95 | Queue p95 | Pages under 2 s |
| --- | ---: | ---: | ---: | ---: | ---: |
| Baseline | 9.11 s | 8.88 s | 9.03 s | 8.56 s | 71 / 500 |
| Combined approval read | 9.23 s | 9.19 s | 9.20 s | 8.79 s | 74 / 500 |

The 500-arrival tail remains dominated by page admission and uneven worker
load. The comparison against the hosted 5.19-second result remains open under
the separate application and database resource budgets.

The updated 100-arrival run finished all 100 pages under two seconds with
zero errors. Its slowest page p95 was 1.27 seconds. With 500 people and 100
agents active for two minutes, all 2,000 pages finished within one second.
The slowest page p95 was 88.47 ms. All 400 screens, 400 run reports and ten
Teams decisions succeeded. The arrival and steady checks shared the Cloud
CPU quota.

A separate 500-arrival trace recorded when each page entered the queue,
acquired a display slot, and released it. After the final page entered the
queue, a worker had all four slots occupied and pages waiting while a peer
had spare slots and an empty queue for 11.40 of the remaining 13.37 seconds.
Those peers had 70.06 slot-seconds of spare capacity in that interval. Peak
admission reached 16 pages. The slowest page p95 was 13.02 seconds in this
run and all requests succeeded. The trace identifies when the busiest
worker could have used capacity from its peers.

### Sharing display slots between workers

A scratch experiment let each of the four workers reserve two display slots
and borrow from eight shared slots, with up to eight pages on a worker and
16 across the replica. The gate acquired slots before the existing page
checks and released them after response delivery. Synthetic tests covered
queued and active cancellation and kernel release after a worker died.

In both orders, the native shared-listener workload used the same signed
pages, 25 live-agent workflows and one Teams decision per burst. The last
column sums unused capacity across the 16 slots while some pages were still
queued after the final queue arrival.

| Run order | Busiest worker | Slowest page p95 | Admitted render p95 | Pages under 2 s | Unused slot-seconds |
| --- | ---: | ---: | ---: | ---: | ---: |
| First pair, four fixed slots per worker | 195 | 7.59 s | 424 ms | 67 / 500 | 30.91 |
| First pair, shared slots | 185 | 8.30 s | 491 ms | 52 / 500 | 19.27 |
| Second pair, shared slots | 191 | 7.59 s | 466 ms | 64 / 500 | 16.99 |
| Second pair, four fixed slots per worker | 279 | 9.31 s | 443 ms | 73 / 500 | 68.19 |

Each run completed all requests and agent workflows with zero errors. Shared
slots reduced unused capacity in both pairs, and the slowest page p95 moved
in opposite directions. The second pair also assigned 88 more pages to the
busiest worker in the fixed-slot run.

Two more pairs pinned every page to an already open connection and assigned
the same 226, 166, 85 and 23 pages by worker, including the same route mix.
All 500 pages used their verified connections in each run. All 25 live-agent
workflows and the Teams decision completed in each run.

| Run order | Slowest page p95 | Queue p95 | Admitted render p95 | Pages under 2 s |
| --- | ---: | ---: | ---: | ---: |
| First pair, fixed slots | 7.27 s | 7.12 s | 408 ms | 91 / 500 |
| First pair, shared slots | 7.92 s | 7.62 s | 427 ms | 90 / 500 |
| Second pair, shared slots | 7.92 s | 7.70 s | 431 ms | 90 / 500 |
| Second pair, fixed slots | 7.94 s | 7.63 s | 412 ms | 94 / 500 |

Shared slots increased render p95 in both pinned comparisons. The browser
tail increased in the first pair and moved by 19 ms in the second. The app
keeps four display slots per worker. Comparing the current build with the
hosted 5.19-second browser result still requires separate app and PostgreSQL
resource limits.

### Per-worker listeners with four display slots

Two pairs compared the native launch modes on `23b307d` with Uvicorn 0.54.0.
Both modes used four workers, four display slots per worker, 20,000 synthetic
people, 500 signed page arrivals, 25 live-agent workflows and one Teams
decision. The app, database and load driver shared the Cloud CPU quota.
The socket checks found one serving socket shared by all workers in the
shared mode and four distinct serving sockets in the per-worker mode.
Accepted sockets had TCP_NODELAY in both modes.

| Run order | Busiest worker | Home p95 | Outside agents p95 | Approvals p95 | Queue p95 | Pages under 2 s |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| First pair, shared listener | 204 | 8.00 s | 7.89 s | 7.98 s | 7.59 s | 69 / 500 |
| First pair, per-worker listeners | 134 | 6.98 s | 6.86 s | 6.83 s | 6.56 s | 76 / 500 |
| Second pair, per-worker listeners | 135 | 6.36 s | 6.30 s | 6.44 s | 6.01 s | 92 / 500 |
| Second pair, shared listener | 260 | 8.05 s | 8.09 s | 7.96 s | 7.63 s | 79 / 500 |

All pages, agent workflows and Teams decisions succeeded in all four runs.
The per-worker mode distributed fresh connections more evenly and shortened
the 500-arrival queue tail by about one to one and a half seconds in the
matched pairs. The Azure kit keeps the shared listener. Validate the opt-in
with the target image, app and database limits, and ingress connection reuse
before using it in Azure.

### Teams vote progress and current card

After a Teams vote has been recorded, the channel Activity audit needs the
saved approval status and quorum count. PostgreSQL now reads that metadata
from the exact workspace without fetching or decrypting the approval text.
The permissions, locked review, signed vote, Activity audit, and fresh card
read remain in place. The fresh row supplies the status, reviewer and time on
a finished Teams card, including when a different reviewer finishes the
request after the first vote.

This local diagnostic uses native shared listeners with four workers,
20,000 synthetic people, 500 signed sessions and 100 enrolled agents. Each
arm sends 24 signed decisions for separate requests in the same six-operation
serial workload. It checks the current card, both audit entries and saved
delivery for each vote. The delayed comparison adds 1.5 ms per direction
per relayed PostgreSQL chunk after warm-up. These runs share four Cloud CPUs
between the app, PostgreSQL and the driver and do not establish the Round 4
release gates.

| Local PostgreSQL transport and run order | Status read p95, base → updated | Teams response p95, base → updated | Teams response max, base → updated |
| --- | ---: | ---: | ---: |
| No added delay, base first | 8.64 → 3.25 ms | 190.93 → 101.92 ms | 193.14 → 116.41 ms |
| No added delay, updated first | 8.98 → 4.59 ms | 156.82 → 146.46 ms | 178.14 → 164.27 ms |
| Added delay, base first | 30.92 → 19.49 ms | 538.44 → 531.35 ms | 592.34 → 537.67 ms |
| Added delay, updated first | 29.30 → 21.64 ms | 542.40 → 493.77 ms | 555.34 → 547.63 ms |

The base was `17ad43d` and the updated build was `9a4ff21`. All 1,152 calls
succeeded. All 576 calls with no added delay were under 200 ms in both
builds. The targeted read still used one transaction and no longer decoded
any approval fields. The fresh card read still used one transaction and one
decode. All 192 timed votes had a signed decision, a separate signed Activity
and a delivered receipt. Unchanged operations also varied between runs, so
the full response difference cannot be credited to the narrower query. The
added-delay cases are for diagnosis, not the 200 ms gate.

The maximum without added delay, across 48 calls per operation and build,
shows the headroom in these runs.

| Serial operation | Base max | Updated max |
| --- | ---: | ---: |
| Home | 77.07 ms | 85.18 ms |
| Outside agents | 99.16 ms | 110.77 ms |
| Approvals | 71.65 ms | 79.94 ms |
| Screen | 160.39 ms | 84.77 ms |
| Report run | 178.95 ms | 112.01 ms |
| Teams decision | 193.14 ms | 164.27 ms |

A separate check alternated the two reads in both orders over one connection
with forced row security and encrypted approval fields. The migration marker
was absent throughout. Both reads returned identical status and quorum for
all 128 pairs. The narrower read was faster in 63 of 64 pairs on each
transport. Median paired savings were 1.96 ms without added delay and
6.06 ms with it. The old read decoded approval fields once per pair, and
the new read decoded none.

### Locked vote review without a bound tally

The PostgreSQL vote writer locks the approval row and checks the reviewed card,
actor, claim, owner and decision round. Native and Teams reviews do not promise
a particular quorum snapshot. They no longer load a signoff list and pending
audit count solely to compare that snapshot. Copilot reviews that bind a
snapshot still load and compare both. The actual vote still enforces distinct
reviewers and quorum, refuses a competing vote when finalization is pending,
uses the same replay receipt and requires signed audit delivery.

The local timing comparison uses the same four-worker native shared listener,
20,000 synthetic people, 500 signed sessions and 100 agents as the previous
Teams check. Each arm measures the same six serial operations and 24 fresh
Teams decisions. The comparison counts the two specific reads inside the
locked review and verifies both signed audit entries for each decision. A
separate goal-backed control checks the owner lock. The app, database and
driver share the four available CPUs. The added-delay arms use a synthetic
1.5 ms per direction and are not a release-gate comparison.

| Local PostgreSQL transport and run order | Locked review p95, base → updated | Teams response p95, base → updated | Teams response max, base → updated |
| --- | ---: | ---: | ---: |
| No added delay, base first | 5.63 → 3.54 ms | 196.33 → 166.40 ms | 217.70 → 187.78 ms |
| No added delay, updated first | 3.61 → 1.74 ms | 102.92 → 148.50 ms | 124.44 → 181.51 ms |
| Added delay, base first | 24.55 → 9.90 ms | 536.88 → 499.30 ms | 544.07 → 529.71 ms |
| Added delay, updated first | 24.26 → 8.85 ms | 580.39 → 511.21 ms | 624.14 → 511.40 ms |

The base was `3d4e0c4` and the updated build was `1d238d7`. The locked review
used one statement instead of three for every timed vote and still decoded
the exact card once. The goal-backed controls still read the owner under a
share lock. All 1,152 serial calls succeeded. Each of the 192 timed votes and
eight owner controls had a signed decision, separate signed Activity and
delivered receipt. The locked phase got faster in all four comparisons, but
the end-to-end Teams p95 moved in opposite directions without added delay.

Without added delay, the base had 287 of 288 calls under 200 ms and the
updated build had 288 of 288. The maximum across 48 calls per operation and
build is shown below. These are shared-host results, not the hosted gate.

| Serial operation | Base max | Updated max |
| --- | ---: | ---: |
| Home | 48.77 ms | 64.10 ms |
| Outside agents | 119.97 ms | 91.84 ms |
| Approvals | 103.76 ms | 65.44 ms |
| Screen | 56.28 ms | 130.96 ms |
| Report run | 174.35 ms | 156.06 ms |
| Teams decision | 217.70 ms | 187.78 ms |

### Workspace Copilot at first use

The existing server gate still decides whether to render the glass launcher.
The launcher loads the protected controller after the first click or
keyboard activation. There is no background load and opening does not look
up a record. The controller stays signed-only and no-store. A failed load
offers an explicit retry, and an observed context or session change discards
any pending open. Once loaded, the same document reuses the controller.

The local comparison uses signed Chromium and PostgreSQL with Home, Outside
agents, and Approvals. Each of four arms uses 48 navigations across desktop
and an emulated mobile profile, first visits and normal same-session
revisits. It measures what loads before people touch Copilot, and separately
the time from a real activation to focus in the record field. Mobile adds
35 ms of latency with an 8 Mbps link and a 2× renderer CPU slowdown. These
single-worker browser measurements are distinct from the hosted HTTP burst
and are not a test of the Round 4 release gates.

Both run orders found the same load difference. In the base build `e6361ee`,
the controller was requested on each of 96 navigations before anyone opened
Copilot. In `cf465da`, none of the 96 closed pages requested it, including
the extended idle checks. Each intentional open loaded the controller once
and focused the record field. The old controller transferred 10,148 bytes
and decoded to 42,332 bytes on every visit, even on a normal warm revisit.

| Median transferred asset bytes with Copilot closed | Base | Demand load |
| --- | ---: | ---: |
| Cold visit | 148,701 | 139,346 |
| Same-session revisit | 14,402 | 4,304 |

| First open to input focus, p95 across the two separate arms | Base | Demand load |
| --- | ---: | ---: |
| Desktop, cold | 5.0–6.0 ms | 76.6–84.2 ms |
| Desktop, revisit | 5.0–8.1 ms | 35.2–40.5 ms |
| Emulated mobile, cold | 18.9–34.4 ms | 72.5–97.9 ms |
| Emulated mobile, revisit | 14.7–15.8 ms | 75.5–78.4 ms |

This moves a signed request from navigation to explicit use. The longest
recorded wait from activation to the visible next-frame proxy was 137.9 ms
with demand loading. Median post-document first paint improved on cold
desktop and mobile in both run orders, and was slightly later on warm
revisits. Tail first paint was mixed. Keep the credit to the reduction in
unused requests and bytes, not a uniform paint gain or the hosted burst.

The release follow-up, `987e19d`, handles an explicit sign-in refusal in the
existing session check. It does not add a check or change when the controller
is requested. The timing tables describe `cf465da`, measured before that
refusal-handling correction.

### Equal worker load, with and without live traffic

Four local runs on `176443f` used four native per-worker listeners and four
display slots on each. Every arm used the same signed Home, Outside agents,
and Approvals mix, 26 matching pending approvals, 20,000 synthetic people,
and 500 established connections pinned to exactly 125 per worker. The page
only arms left the 25 enrolled agents idle. The mixed arms ran their 25 live
workflows and one signed Teams decision. The Teams decision could finalize
one of the seeded requests during the burst. The driver scheduled the first
agent tasks before the page tasks in both mixed arms.

| Arm in measurement order | Home p95 | Outside agents p95 | Approvals p95 | Combined page queue p95 | Pages under 2 s |
| --- | ---: | ---: | ---: | ---: | ---: |
| Page only | 5.344 s | 5.326 s | 5.339 s | 5.170 s | 171 / 500 |
| Mixed | 8.150 s | 8.117 s | 8.179 s | 7.902 s | 63 / 500 |
| Mixed | 7.512 s | 7.480 s | 7.482 s | 7.305 s | 80 / 500 |
| Page only | 5.512 s | 5.477 s | 5.458 s | 5.278 s | 153 / 500 |

All 2,000 documents, 50 live agent workflows, and two Teams decisions
completed without errors. Adding live traffic increased the slowest page
p95 by 2.835 seconds in the first order and 2.000 seconds in the reverse
order. The increase was mostly in the application queue. Client start to
ASGI entry p95 was 25–38 ms with pages alone and 100–105 ms with mixed
traffic. Delivery after the server wrote headers had p95 below 13 ms in
every route and arm.

The sampled PostgreSQL socket-wait median increased for every route in both
comparisons. Approvals moved from 108 to 140 ms and from 92 to 132 ms.
Median pool checkout stayed below 0.3 ms. Mixed arms also consumed more CPU
and were throttled in 20–21 shared CPU periods, compared with 1–5 in the
page-only arms. Socket wait is nested within database operations and includes
scheduling and transport. It does not isolate PostgreSQL execution time or
establish that larger pools would help.

These are HTTP-document times, not browser paint. The established connections
held worker assignment constant and excluded fresh accept imbalance. The app,
database and driver shared four CPUs. This isolates a local traffic-mix
effect, not a comparison with the hosted 5.19-second mixed result or a new
Round 4 release test. The default listener and application code are unchanged.

An isolated follow-up alternated 64 pairs of Home approval-queue reads on
one warm PostgreSQL connection with encryption and RLS. Omitting unused
scope and detail only for the two governance sources reduced encrypted
field opens from 93 to 41 and saved a median 0.856 ms per read. The result
preserved ordering, the rendered Home fields, and the full private records
and exact private grant digest. SQL time did not improve. This does not
establish a gain at mixed-burst p95.

The [next mixed test](#fresh-outside-agent-runs-start-active) separates
PostgreSQL execute, fetch, and commit on signed approval rendering and live
run start and finish.

### Fresh outside-agent runs start active

On SQLite and PostgreSQL, start now inserts the fresh outside agent's goal
as active in one transaction. It no longer publishes a pending goal and
then claims it. The old PostgreSQL path also read the event binding before
claiming. The new path doesn't claim existing goals and leaves the event
checks, emergency stop, enrollment checks, and signed audit calls unchanged.

The local mixed test used the same established connections, initial 26
approval cards, synthetic directory, and per-worker routing as above. Each
arm ran 500 signed documents, 25 live agent workflows, and one signed Teams
decision. The baseline was `7716936` and direct active insert was `9bf9419`.
Named instrumentation sampled 13 signed Approvals requests and all 25
starts and 25 finishes in each arm. All documents, live workflows, and
Teams requests completed successfully.

| Arm in measurement order | Home p95 | Outside agents p95 | Approvals p95 | Live start p95 | Live finish p95 | Teams p95 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Baseline | 7.217 s | 7.172 s | 7.194 s | 1.946 s | 1.731 s | 3.059 s |
| Direct active insert | 7.316 s | 7.329 s | 7.332 s | 1.718 s | 1.743 s | 2.425 s |
| Direct active insert | 7.225 s | 7.097 s | 7.184 s | 1.972 s | 1.584 s | 2.593 s |
| Baseline | 7.874 s | 7.846 s | 7.796 s | 1.852 s | 1.573 s | 2.835 s |

In both orders each live start saved two goal transactions. Across the
full start request, median PostgreSQL driver counts went from eight to six
connection checkouts, 17 to 10 execute calls, 12 to eight fetch calls, and
four to two commits. Median client socket wait fell from 351 to 270 ms and
from 489 to 304 ms. Neither start nor slowest-page p95 improved consistently.
The socket spans include host scheduling and transport. This is a local
HTTP comparison, not a browser paint or hosted Round 4 result.

The signed Approvals render still reads the pending cards and then the vote
progress for visible cards. Both reads checked the encryption migration
marker in the fixture. The vote-progress query selects no sealed fields.
Live-run completion spent a median 246–548 ms settling spend. That span
includes lock acquisition. The lock sub-timer missed the acquisition
because it began after the context manager acquired the fence and row lock.
The [follow-up trace](#live-run-finish-waits-at-the-authority-fence) measures
these waits separately without changing lock order.

### Live-run finish waits at the authority fence

The spend meter now requires a readable enrollment record before changing
it. If the first read failed and a second read succeeded, the former
lenient read could build an update from an empty record and overwrite other
enrollments. PostgreSQL now reads the record once, strictly, and writes it
under the same row lock. File-backed deployments still check the stored
record immediately before writing because an outside file edit does not
take the app's advisory lock. The authority fence, lock order, and signed
finish audit call are unchanged.

The mixed fixture retained 500 pinned signed pages, 25 live agent workflows
and one signed Teams decision per arm. The trace separates entry into the
authority fence, the local mutex and OS file lock, PostgreSQL record lock
setup, and elapsed time inside the fence until the record commit. These
spans overlap and include host scheduling. They should not be added or
interpreted as PostgreSQL engine execution time.

| Arm in measurement order | Finish p95 | Slowest document p95 | Median time to acquire fence | Median record hold through commit |
| --- | ---: | ---: | ---: | ---: |
| Baseline `ef42ae3` | 2.321 s | 7.089 s | 656 ms | 70 ms |
| Strict snapshot `388dc42` | 1.784 s | 7.088 s | 198 ms | 52 ms |
| Strict snapshot `388dc42` | 1.553 s | 7.019 s | 251 ms | 44 ms |
| Baseline `ef42ae3` | 1.738 s | 6.815 s | 423 ms | 50 ms |

All 2,000 documents, 100 agent workflows, and four Teams decisions completed.
Every finish kept the same record lock setup and one payload write. All 50
revised finishes performed one strict locked record read rather than two
reads. Whole-request median driver counts fell from 28 to 27 execute calls
and from 15 to 14 fetch calls. Median spend-settlement time fell from 766 to
271 ms and from 562 to 351 ms. Finish p95 improved in both run orders.
Slowest-document p95 was flat in one order and increased by 204 ms in the
other. The wait reductions depend on shared load and scheduling, so the
table does not imply the one statement alone accounts for every saved
millisecond or improves hosted page latency. Only document connections were
pinned. The workers that received live finishes varied across arms, and the
shared CPU quota was throttled more in both revised arms.

On the baseline, record lock entry took medians of 26–32 ms and connection
checkout stayed near 0.02 ms. Waiting to enter the application authority
fence was the larger delay. That fence is also used to protect authorization
changes from racing an external action. The next completion work should
remove partial commits and repeated work without removing that protection.

### Atomic live-run finish writes

The live finish keeps the initial ownership and live-state read before
screening the supplied text. SQLite and PostgreSQL now recheck the goal
under the writer lock and commit its step trail, ended episode, terminal
state, and signoff invalidation together. Spend settlement and signed audit
delivery still run afterward. The timing comparison is for the database
transition, not a change to the response or retry contract.

The mixed fixture used 500 established signed page connections distributed
equally across four workers, 25 live outside-agent workflows, and one
signed Teams decision per arm. The measured finish used the saved title
instead of a submitted summary and sent no step log. In both orders the
named goal and episode path moved from five to three business SQL calls
and four to two commits, including the initial ownership read. Scope bind
and encryption-marker calls on that path moved from eight to four. Tests
with step details independently verify the saved content and ordering.

| Arm in measurement order | Finish median | Finish p95 | Slowest signed document p95 |
| --- | ---: | ---: | ---: |
| Baseline `88f0c37` | 1.263 s | 1.533 s | 6.515 s |
| Atomic finish `6c66365` | 0.946 s | 1.593 s | 6.822 s |
| Atomic finish `6c66365` | 1.172 s | 1.603 s | 6.395 s |
| Baseline `88f0c37` | 1.267 s | 1.565 s | 6.557 s |

All 2,000 documents, 100 workflows, and four Teams decisions succeeded.
Median finish latency improved in both orders, while finish p95 was slightly
higher in both. The slowest document p95 changed direction by run order.
This benchmark shares local CPU and only pins document connections. It
shows fewer database operations and enforces an atomic transition, but it
does not establish a tail latency improvement or a hosted gate result.

### Confirmed live-finish replies

A newly accepted finish reserves its receipt in the existing atomic goal
transaction. After spend and audit acknowledge, the service writes the
confirmed response in one additional transaction. An exact retry of a
confirmed finish reads the saved flags without repeating those effects. An
unconfirmed receipt does not restart spend or audit delivery.

The mixed comparison measures first finishes, not receipt reads on replay.
It uses the same 500 signed page connections, 25 live outside-agent
workflows, and one Teams decision per arm, with a nonzero synthetic cost
on both revisions. No second run report is submitted for a confirmed run.

| Arm in measurement order | Finish median | Finish p95 | Slowest signed document p95 |
| --- | ---: | ---: | ---: |
| Baseline `191b6c2` | 1.154 s | 1.691 s | 7.184 s |
| Confirmed receipt `1e57d77` | 1.259 s | 1.453 s | 7.156 s |
| Confirmed receipt `1e57d77` | 1.306 s | 1.554 s | 7.017 s |
| Baseline `191b6c2` | 1.199 s | 1.571 s | 7.045 s |

All 2,000 documents, 100 workflows, and four Teams decisions succeeded.
The confirmation added one statement and one commit to the named goal and
episode path, and two ancillary scope and encryption-marker calls. The
ordinary audit write still happened once per finish. Median finish time
increased by 105–107 ms. Finish p95 was lower in both arms, by 238 ms in one
order and 17 ms in the other. Slowest document p95 changed by less than
28 ms. These shared-CPU trials do not show a durable tail improvement or a
new hosted speed-gate result.

### Restart-safe live-finish delivery

The new receipt saves prepared facts with the terminal goal. The charge and
its acknowledgment commit together in the enrollment record. The world
receipt records the confirmed charge before audit, then confirms the reply
after the audit row is durable. A retry can resume the exact pending phase.
The first finish now does more database and audit work to make this
possible. The measured workload is for new finishes, not receipt replays.

The first recovery candidate (`3e84b87`) failed the local performance
comparison. In two matched orders, finish p95 went from 1.529 to 5.566
seconds and from 1.603 to 5.665 seconds. Each arm ran 500 signed document
requests, 25 live agent workflows, and one signed Teams decision without
errors. The timed finish used 37 driver statements and nine commits, up
from 24 statements and five commits. Strict audit p95 was 3.300–3.760
seconds, including time waiting for locks. It was not valid to infer that
any single database statement took that long.

The follow-up retains full signed-chain validation. It can reuse a
successful signature check only for the same trusted public key,
signature, and signed hash. It reuses proof of a file prefix's hashes and
chain links only after rereading the log and matching the exact prefix
bytes and current trusted keys. Verification starts at the saved chain tip
for rows appended to that exact prefix. It also removes a proven prior
spend marker in the next charge's existing sidecar write instead of taking
a second write lock at the end of the finish. Unknown markers are not
evicted.

| Fresh matched arm | Finish median | Finish p95 | Slowest signed document p95 |
| --- | ---: | ---: | ---: |
| Confirmed-only receipts `28824d4` | 1.438 s | 2.041 s | 7.758 s |
| Restart-safe delivery `beb8966` | 3.080 s | 3.465 s | 7.549 s |

All 1,000 documents, 50 live workflows, and two Teams decisions completed
in this pair. The final path used 27 driver statements and seven commits
per finish. An intermediate candidate with signature reuse but without
prefix reuse had a 4.220-second finish p95 in a separate matched test.
Shared CPU scheduling and lock wait varied between windows. The final
comparison therefore supports a smaller regression, not a finish latency
or hosted browser speed pass. Waiting to acquire the spend fence and the
audit identity lock remained material. Their spans overlap and should not
be added to one another. This burst finishes only one run per agent. A
steady test must also exercise cleanup of prior markers for the same agent.
For a matched diagnostic, prime each enrollment with an untimed live
finish before the measured burst and keep the same agent keys. For the
sustained variant, run successive start, heartbeat and finish cycles per
enrollment. The one-call report loop does not exercise marker cleanup and
should not stand in for this test.

### Live-run expiry and scorecard store reuse

The first matched comparison used frozen `dacd333` and `caf16ae` in
baseline, candidate, candidate, baseline order. Each arm sent 500 signed
document requests to the same four worker slots, ran 25 live agent
workflows, and decided one signed Teams card. An untimed finish for each of
the same 25 enrollments left a prior spend acknowledgment. The measured
finishes proved their normal prior-marker cleanup, and all requests
completed in both orders. A separate serial read of 25 exact signed
scorecards followed the burst. This is a prepared mixed burst, not the
Round 4 steady test or a hosted browser check.

The first expiry build increased slowest document p95 from 7.375 to 8.058
seconds and from 7.488 to 8.248 seconds in the matched orders. It opened
a new PostgreSQL world on each expiry scan. The four observed natural
ticks each ran 79 driver statements. The two that overlapped the mixed
bursts took 1.627 and 1.941 seconds of wall time. Those spans include
contention and scheduling, not just database execution. The separate
scorecard reads also opened a world, using 106 driver statements per
request compared with 104 before the new status projection.

The follow-up uses the already initialized dashboard store for the timer
and scorecard. The timer still binds the deployment workspace before the
lookup. Scorecards still validate page permission and retain scoped goal,
expiry, and accounting reads. The change removes redundant backend
initialization. It does not cache permissions, deadlines, or status results.

The exact `e3c5845` build repeated both orders against `dacd333`. Its four
natural timer ticks ran two driver statements each. The two overlapping
ticks took 52.669 and 52.623 ms of wall time. Each scorecard used 29 driver
statements instead of 104 before the expiry change or 106 before store
reuse. All 2,000 documents, 100 measured live workflows and four Teams
decisions succeeded in the final comparison.

| Local p95 | Baseline A | Store reuse A | Baseline B | Store reuse B |
| --- | ---: | ---: | ---: | ---: |
| Exact signed scorecard, separate serial reads | 226 ms | 94 ms | 228 ms | 164 ms |
| Live start | 1.668 s | 1.903 s | 1.430 s | 1.654 s |
| Heartbeat | 439 ms | 525 ms | 466 ms | 661 ms |
| Live finish | 3.787 s | 3.215 s | 4.107 s | 3.606 s |
| Slowest signed burst document | 7.058 s | 7.267 s | 7.764 s | 7.662 s |

The signed scorecard improved in both orders, and the timer no longer
pays for backend initialization. Start and heartbeat still lost time in
both pairs. Finish improved in these pairs, but this does not establish a
serial or steady speed pass. The slowest document improved in only one
order. The ordinary timer sample does not test a deployment with a large
backlog of overdue runs. The nested heartbeat store span moved from 114 to
96 ms p95 in one pair and from 121 to 197 ms in the other, even though the
typical driver statement count was unchanged. Do not attribute the whole
heartbeat regression to its row lock. The candidate's three slowest start
replies by server arrival-to-headers in each order spent 728–997 ms in the
signed audit sink. Separate audit contention, authorization, and worker
scheduling before changing locks.
The hosted page gate remains open.

### Live-run authority read and audit lock attribution

The next primed mixed comparison used frozen `1f32714` and `9ce717d`
in baseline, candidate, candidate, baseline order. Each arm completed
500 pinned signed document requests on four native workers, 25 measured
live workflows, and one signed Teams decision. Untimed priming left a
prior spend marker for each measured finish, and all 100 measured
finishes verified normal marker cleanup. This was a local mixed burst,
not a hosted or steady speed-gate test.

The candidate combines the fresh PostgreSQL trust and enrollment reads
after the emergency-stop check. For a fresh live start it also omits a
migration-marker read that is used only for legacy decryption. The start
transaction still binds the workspace and saves the sealed goal and origin.
The deadline and ownership checks are unchanged. Compared within the same
request paths, starts dropped from eight or 11 driver statements to six or
nine, and heartbeats dropped from seven or 10 to six or nine. The higher
count includes an emergency-stop cache miss. There was no new cache of
authority, configuration, or heartbeat decisions.

| Local p95 | Baseline A | Candidate A | Baseline B | Candidate B |
| --- | ---: | ---: | ---: | ---: |
| Live-start trust and enrollment | 197 ms | 128 ms | 184 ms | 115 ms |
| Heartbeat trust and enrollment | 121 ms | 88 ms | 96 ms | 100 ms |
| Live start, full HTTP | 1.514 s | 1.743 s | 1.660 s | 1.580 s |
| Heartbeat, full HTTP | 530 ms | 477 ms | 532 ms | 531 ms |
| Slowest signed burst document | 7.699 s | 7.359 s | 7.127 s | 7.515 s |

For baseline admission time, add its two sequential authority spans
within each request before taking p95. The new authority phase was
faster at the median for both operations in both orders. End-to-end start
and document tails moved in opposite directions across the two orders.
This establishes fewer database operations, not a repeatable page speed
win. The historical hosted gate remains open.

The instrumented live-start waits identify a stronger target. Across all
four arms, p95 waiting for the process-local audit sink lock was 508–818 ms.
The day-lock wait was 88–194 ms and the append's durable flush was 16–25 ms.
These are separate nested distributions, not time that can be added or
subtracted. Next, test whether strict finish delivery can release the
process-local sink lock before waiting for the shared identity guard,
without changing exact audit proof or the locked append and flush. The
heartbeat also makes five synchronous worker hops. The response-validation
worker did less than 0.11 ms of measured work at p95 while dispatch and
resume waited tens of milliseconds. Measure a shorter response path
separately without changing the validated response or permission checks.

### Let live starts pass a waiting finish

Frozen `a330343` and `a4289d3` ran in baseline, candidate, candidate,
baseline order. The same primed fixture used four native workers and 500
pinned signed page reads, 25 measured live workflows and one signed Teams
decision per arm. All 2,000 documents, 100 workflows and four decisions
succeeded. Each measured finish still exercised prior spend cleanup.

The new live-finish writer pins its segment and signer under the local
sink lock. It releases that lock before acquiring the identity guard.
Signed append always takes a day lock before the signer mutex and append
handle. An anchored-day fallback releases the identity guard before
selecting a fresh signer, then reacquires the guard and repeats exact
receipt proof. This keeps chain verification and flushing in place.

| Local p95 | Baseline A | Candidate A | Baseline B | Candidate B |
| --- | ---: | ---: | ---: | ---: |
| Live start, full HTTP | 2.094 s | 1.625 s | 2.227 s | 1.622 s |
| Heartbeat, full HTTP | 539 ms | 491 ms | 527 ms | 601 ms |
| Live finish, full HTTP | 4.950 s | 3.456 s | 4.494 s | 3.773 s |
| Slowest signed burst document | 10.100 s | 7.278 s | 9.303 s | 8.175 s |
| Start wait for local sink lock | 849 ms | 781 ms | 884 ms | 603 ms |
| Finish wait for local sink lock | 921 ms | <0.01 ms | 1,399 ms | <0.01 ms |
| Finish wait for shared identity guard | 843 ms | 1,531 ms | 1,400 ms | 1,649 ms |

The local sink queue for finishes nearly disappeared. Finishes can reach
the shared guard without that queue and waited longer there in both orders.
Starts, finishes and the slowest document were faster in the two
matched runs. Heartbeats did not improve consistently. Shared CPU usage
and throttling varied, and the nested wait spans overlap. Do not ascribe
the entire HTTP improvement to the lock change or treat this as a hosted
speed-gate result. The shared identity guard and same-day serialization
are the next places to measure. Do not weaken the exact retained proof or
durable flush to reduce those waits.

In the candidate arms, the exact lookup in this one-day fixture was
59 and 68 ms p95. The proof inside the strict day section was 699 and
411 ms p95, and each worker's first observed finish had its largest proof
span. That suggests a cold verification cost, but the trace did not count
prefix hits or verified suffix rows. Measure those directly in a separate
cold-versus-warmed test before changing the shared guard. A warm result
cannot acknowledge a receipt by itself.

### Verify the first live-finish prefix before the shared guard

A one-day run on `be713c7` tagged the first observed proof for each of four
workers, including untagged priming. All four first proofs missed the
prefix cache. Three landed in the timed 500-document, 25-workflow burst.
They rehashed 228, 231 and 234 rows and held the shared identity guard for
828, 818 and 792 ms. Their verifier wall times were 713, 700 and 746 ms,
versus 89, 90 and 77 ms of thread CPU. The other 22 timed finishes all hit
the exact prefix. They had a median of two rehashed suffix rows, 18.6 ms
of verification and 84.6 ms holding the identity guard.

Experimental `5907ec1` takes one speculative pass per active day and process-local
writer, outside the sink, identity and day locks. It reads at most two MiB
through a private descriptor, verifies only complete rows, and can
publish only a valid prefix when the cache is still cold. It makes no
extra wrapped-key lookup. The locked writer still reads current bytes
and trusts only current keys. It must match the exact prefix and verify
any suffix or perform a full proof. Retained lookup, rollover and flush
continue to use the same authority.

The exact four-arm comparison used `be713c7`, `5907ec1`, `5907ec1`, then
`be713c7`. Each arm used four native workers, the same priming, 500 pinned
signed documents, 25 measured live workflows and one signed Teams vote.
All work completed in all arms without HTTP failures.

| Local measurement | Baseline A | Candidate A | Baseline B | Candidate B |
| --- | ---: | ---: | ---: | ---: |
| First authoritative prefix reuse | 0/4 | 4/4 | 0/4 | 4/4 |
| First timed proof rehashed rows, median | 230 | 3 | 231 | 4 |
| First timed identity guard hold, median | 702 ms | 130 ms | 818 ms | 110 ms |
| All timed identity guard hold, p95 | 702 ms | 158 ms | 818 ms | 356 ms |
| All timed identity guard wait, p95 | 1,698 ms | 312 ms | 2,056 ms | 319 ms |
| Live start HTTP p95 | 2.135 s | 1.396 s | 1.745 s | 2.865 s |
| Heartbeat HTTP p95 | 560 ms | 502 ms | 707 ms | 994 ms |
| Live finish HTTP p95 | 3.667 s | 3.101 s | 3.754 s | 4.475 s |
| Slowest signed page HTTP p95 | 7.893 s | 7.576 s | 7.859 s | 9.988 s |

Three timed speculative proofs in each candidate arm moved most of the
cryptographic work outside the guard. They still took 884 and 801 ms median
there. On the shared four-CPU environment, aggregate measured CPU moved
from 30.6 to 29.5 seconds and from 31.0 to 38.2 seconds between the paired
arms. This does not identify the cause of the page regression. Shorter
lock holds were reproducible, but shorter HTTP response times were not.
The experiment is not enabled in the default runtime. It does not change
the evidence for the hosted 5.19-second page result or pass a Round 4 gate.

In these four runs, signed documents reused already accepted connections.
Across all three routes, p95 wait for a page slot ranged from 7.31 to
9.59 seconds. P95 after admission through headers was 0.45 to 0.70 seconds,
and p95 from client start to ASGI dispatch was 0.06 to 0.43 seconds. These
are separate distributions, not pieces to subtract from a page's p95.
Compare page-only and mixed runs with separate fixed resource budgets before
changing admission or attributing page tails to live audit work. This
workspace has a four-CPU aggregate quota, so it cannot independently give
the app four CPUs and reserve separate database and driver capacity. Label
a scaled local comparison as such and leave release qualification open.

### Isolate live traffic from the signed page queue

On frozen `ae5dfad`, run page-only, mixed, mixed, then page-only using the
same 500 warmed and pinned signed documents, four workers and four page
slots per worker. The mixed arms also ran 25 live workflows and one signed
Teams decision. All 2,000 documents, 50 workflows, and two decisions
succeeded. Each worker received the same 125 document requests per arm.

The app and supervisor threads used logical cores 0 and 1. Observed
PostgreSQL tasks used core 2 and driver threads core 3, checked around every
timed burst. This is scaled CPU affinity, not independently allocated CPU
quotas or memory caps. All tasks shared the Cloud four-CPU and 16 GiB
limits. Aggregate throttling varied across the arms.

| Worst-route HTTP p95 | Page-only | Mixed | Added wait |
| --- | ---: | ---: | ---: |
| A | 7.343 s | 8.164 s | 0.822 s |
| B | 6.205 s | 7.770 s | 1.565 s |

Live traffic made both samples slower, but did not add the predeclared
one second in both orders. Even without live traffic, page admission
accounted for at least 96% of the same slowest requests. Across the arms,
page-slot wait p95 was about 6.01–7.92 seconds, admitted-to-headers p95
0.24–0.59 seconds, and pre-ASGI p95 0.04–0.12 seconds. Measure time holding
the page slot and how that changes with a bounded number of slots before
choosing a change. These local HTTP results do not pass the hosted gates.

In the page-only arms, app workers consumed 14.11 and 12.21 CPU seconds.
Even with both logical cores fully occupied, that work would take 7.06 and
6.11 seconds, close to the observed slowest route. It supports measuring work
per admitted request before increasing the slot limit again. Separately
compare the new live-start prepare, exact audit and activation stages with
the original path. Do not omit the audit or treat a faster incomplete
start as a performance pass.

The next isolated candidate on `codex/approval-vote-only-marker-exp`
removes one repeated encryption-marker lookup from the already-authorized
PostgreSQL vote progress read. Card retrieval still checks encryption and
filters the permitted IDs before votes are fetched. Focused tests preserve
the tally, empty results, workspace isolation under forced row-level
security and retry after a failed vote query.

### Measure the vote-only query change under page load

On frozen `e658886` and `df38c22`, the four matched arms ran baseline,
candidate, candidate, baseline. Each arm used 500 already connected signed
document requests, four app workers, four page slots per worker and the same
scaled CPU affinity as the prior test. There were no timed agent or Teams
calls. All 2,000 documents succeeded. Affinity was checked, but the arms did
not have exclusive CPU or independent memory budgets and shared host
scheduling could vary.

| Local HTTP p95 | Baseline A | Candidate A | Baseline B | Candidate B |
| --- | ---: | ---: | ---: | ---: |
| Home | 5.917 s | 6.385 s | 6.630 s | 6.056 s |
| Outside agents | 5.915 s | 6.405 s | 6.617 s | 5.992 s |
| Approvals | 5.917 s | 6.428 s | 6.662 s | 6.042 s |
| Slowest route | 5.917 s | 6.428 s | 6.662 s | 6.056 s |
| Approvals page-slot hold | 392 ms | 451 ms | 483 ms | 381 ms |

The exact vote projection made three SQL executes on the baseline and two
on the candidate across all 52 sampled Approvals traversals. The candidate
removed the repeated marker read from all of them. The protected card
projection still checked its marker, and forced row-level security on a
separate fixture preserved workspace isolation. Slot hold was measured
through release, separately from the end of the HTTP response.

Worst-route p95 became 8.6% slower in one order and 9.1% faster in the
other. The result fails the predeclared requirement to improve by at least
5% in both orders without a route regressing by more than 5%. The same
slow requests spent at least 89.9% of their time waiting for a slot. Worker
CPU time tracked the direction of the response time rather than showing a
stable lower cost in both pairs, and no shared-limit throttling periods
were recorded. This leaves the query optimization on its experimental
branch. Profile the work common to the admitted pages before changing
slot limits or applying more small database adjustments. It is not a hosted
speed-gate or browser-paint measurement.

### Attribute work inside a signed page slot

Frozen `a8173c5` served a page-only burst of 500 pinned, warmed signed
requests. Four workers with four page slots each received 125 requests
apiece. The app used logical cores 0–1, disposable PostgreSQL used core 2,
and the driver used core 3 under the same shared four-CPU limit. No live-run
or Teams calls overlapped the pages. The trace accepted 39 detailed samples,
13 per route, each with all required phases and three offloaded worker calls.

| Signed route | HTTP p95 | Page slot hold, median / p95 | Offloaded CPU, median |
| --- | ---: | ---: | ---: |
| Home | 6.893 s | 237.7 / 463.9 ms | 20.209 ms |
| Outside agents | 6.849 s | 144.8 / 335.5 ms | 16.440 ms |
| Approvals | 6.868 s | 227.2 / 390.0 ms | 29.113 ms |

Jinja took 4.389 ms of exclusive worker CPU, signed identity resolution
2.610 ms, and role resolution 2.229 ms, weighting the route medians by
the request split. Global config snapshots took 0.428 ms, navigation
0.349 ms, and checking config inputs 0.338 ms. The snapshots were called
31–36 times per median sample, but each median sample read the global
source and parsed the config file only once. Role calls also include
existing memo hits. This does not support replacing global config reads
or caching permission decisions across requests.

The notable route-specific medians were Home section assembly at 4.951 ms
and pending approvals at 3.639 ms, the Outside agents roster at 2.280 ms,
and Approvals card preparation and queue reads at 7.031 and 3.997 ms.
The maximum unattributed worker CPU was below 0.950 ms in the detailed
samples. The app used 13.54 CPU-seconds, with no shared-limit throttling
periods observed. The slowest five percent of Home requests spent at least
96.7% of their own time waiting for a slot.

This is a single local attribution baseline. Its timing does not establish
a causal improvement, browser paint, or hosted qualification. The signed
fixture uses real enrolled browser sessions backed by the login store.
On that path the browser login availability check resolves the current OIDC
configuration, and verification of the same cookie then resolves it again.
Test one configuration per verification attempt, with no cross-request
cache and no change to session revocation or SAML behavior. Require at least
5% lower worst-route HTTP p95 in both paired orders and no route regression
over 5% before promoting a local latency change.

### Test one OIDC configuration per signed-cookie verification

The four matched page-only arms ran `a8173c5`, `780305b`, `780305b`, then
`a8173c5`. They used the same 500 pinned, warmed signed documents, four
workers and scaled affinity. All 2,000 documents succeeded. The experimental
change reused the current OIDC configuration only within one cookie
verification attempt. No verification, current session check, or SAML
fallback was removed. The next request still read the new signing key.

| Local HTTP p95 | Baseline A | Candidate A | Baseline B | Candidate B |
| --- | ---: | ---: | ---: | ---: |
| Home | 5.074 s | 5.875 s | 5.772 s | 5.590 s |
| Outside agents | 5.021 s | 5.857 s | 5.745 s | 5.573 s |
| Approvals | 5.047 s | 5.896 s | 5.767 s | 5.541 s |
| Slowest route | 5.074 s | 5.896 s | 5.772 s | 5.590 s |

All 176 separately sampled warm-up requests confirmed the intended change.
Configuration loads fell from two to one and secret-provider resolutions
from four to two per verification. Cookie validation and the current
stored-session check still ran once each. Median config-phase CPU fell
0.060–0.120 ms across routes and orders. Both focused postures passed 181
tests each, including signing-key rotation, missing-key refusal, and the
unchanged SAML fallback. Five PostgreSQL-dependent cases were not run in
each focused posture.

Worst-route HTTP p95 was 16.2% slower in one order and 3.2% faster in the
other. The same slow requests still spent at least 95.4% of their time waiting
for a slot. This does not pass the paired gate. Leave the experiment off the
default runtime. Next, profile substantial card and Home projection work and
rendering before testing another candidate. No hosted qualification or
browser-paint improvement was measured.

### Measure the actual signed Jinja row loops

Frozen `ec6a447` used the same signed PostgreSQL page-only fixture. Before
timing, 16 fixed inputs produced identical rendered bytes with and without
instrumentation, including operator and administrator views. A separate
24-pair same-worker check per row route met both instrumentation limits of
0.75 ms and 10% median CPU. The measured differences were −0.047 ms on
Approvals and +0.165 ms on Outside agents. The small negative control
difference is variation, not a product improvement.

Two probes tried to split approval-card preparation further. The broad
probe added 1.717 ms of median CPU (29.78%), and the sparse scanner probe
still added 1.148 ms (17.09%). Neither passed its overhead gate. No timed
scanner breakdown was collected and these probes do not rank the scanner
against validation or canonicalization.

The unchanged coarse model timers remained useful. Approvals card preparation
took 8.301 ms inclusive and 5.965 ms after subtracting instrumented children
per median sample. The pending card read and vote progress read took 3.867 ms
and 1.538 ms inclusive. Do not add nested spans or subtract route medians.

All 500 signed pages in the row-only baseline succeeded. The sampled
templates ran their original row loops once, without a second render.

| Row loop | Samples | Rows per sample | Median CPU | Median wall time | Median share of Jinja CPU on the same response |
| --- | ---: | ---: | ---: | ---: | ---: |
| Approvals | 13 | 26 | 2.537 ms | 5.761 ms | 63.77% |
| Outside agents | 13 | 25 | 1.657 ms | 14.096 ms | 45.74% |

Home, Outside agents and Approvals had HTTP p95 of 5.689, 5.600 and
5.687 seconds, respectively. The slowest Home requests spent at least
95.6% of their own time waiting for a slot. Workers used 11.59 CPU-seconds
with no shared-limit throttling periods observed. These are measurements
of an unchanged release, not a before/after improvement or the hosted
browser result. Row CPU sets an upper bound, not a savings estimate. Keep
the same cards, controls, order and permissions in any rendering change.

### Test one decode of a bound approval text envelope

Frozen `8e5e39e` and scratch `434dd10` ran baseline, candidate, candidate,
baseline. All 2,000 warmed signed pages succeeded at the same scaled
CPU affinity and page-slot limits. No agent or Teams calls overlapped the
timed pages. The candidate reuses the parsed bytes once per bound field,
then still authenticates the original tenant and column. It leaves unbound
fallback, withholding and decryption key lifetime unchanged.

The 26-card fixture has two bound fields per card because its department
scope was unset. Each sampled Home and Approvals warm request opened all
52 fields with the real authenticated decoder. Across the 176 separately
sampled warm requests (44 per arm), the 116 reads of that card batch cut
structural parses from 208 to 52 with 52 successful authenticated opens on
both arms. Outside agents did not read the batch. The sampled decoder CPU
was 0.92–1.39 ms lower across paired orders and affected routes. That
measurement includes probe calls, so it is not a direct production savings
estimate. The structural parse probes were removed before the timed burst.

| Local HTTP p95 | Baseline A | Candidate A | Baseline B | Candidate B |
| --- | ---: | ---: | ---: | ---: |
| Home | 6.457 s | 5.992 s | 5.901 s | 5.909 s |
| Outside agents | 6.406 s | 6.004 s | 5.850 s | 5.899 s |
| Approvals | 6.443 s | 5.996 s | 5.910 s | 5.863 s |
| Slowest route | 6.457 s | 6.004 s | 5.910 s | 5.909 s |

Worst-route HTTP p95 improved 7.0% in the first order and 0.02% in the
reverse. Median Approvals slot hold was 16.2 ms lower and then 2.8 ms
higher. At least 94.97% of the same slow requests was still spent waiting
for a slot. The candidate proves the duplicate work is removable but
misses the requirement to improve p95 by at least 5% in both orders. It
was not promoted. The hosted result and Round 4 release gates remain open.

For the next listener comparison, hold the upstream keep-alive pool and
arrival schedule fixed, but measure worker assignment rather than pinning
it. Earlier fresh connections benefited from per-worker listeners. These
pinned diagnostics cannot establish whether that gain survives ingress
reuse. Test the same one-replica image with the app and PostgreSQL at their
separate deployment limits, and report proxy wait, pre-ASGI time, page-slot
wait and the agent call timings separately. This workspace does not
have the CPU headroom to reserve those separate budgets.

### Check listener test capacity before traffic

The target-like listener runbook fixes one synthetic HTTP/1.1 proxy pool
at 64 warmed upstream connections. Both launch modes get the same seed
and arrival schedule. The proxy must reuse the same sockets without
retry, recycling or forced worker assignment. Otherwise it cannot test
the distribution difference. Record proxy wait separately from app
admission wait and actual slot hold. This declared pool is not a claim
about the real Azure ingress.

The read-only cgroup preflight declined the current Cloud before any
traffic. It has four CPUs of quota and 16 GiB shared. The proposed
co-located test needs separate budgets of four CPUs and 8 GiB for one app
replica, two CPUs and 8 GiB for PostgreSQL, and one CPU and 1 GiB each for
proxy and driver. No app, proxy or database ran for this preflight. The
existing listener default and hosted speed qualification are unchanged.

### Check whether offscreen Approval cards can render later

Scratch `e4d0145` kept the signed Approval cards, permissions, controls and
glass styling, but let Chromium delay rendering offscreen cards after the
first two. The first two cards, a linked or focused card, and print kept
normal rendering. The private fixture used 26 screened approvals, one
inaccessible neighboring request, a signed approver, and a signed viewer.

Both initial browser calibrations passed desktop and mobile checks for
the exact link, keyboard order, accessibility heading, printing and cancel.
The baseline arm completed 56 measured navigations. The first candidate
arm stopped when the exact late card was not in view at one browser
checkpoint. Its earlier log did not distinguish between the direct link,
in-page fragment and keyboard checkpoints. A separate stage-labelled
diagnostic passed all six checks across desktop and mobile, but did not
resolve the intermittent observation. No paired paint result was accepted.
The experiment was not promoted and the preview's glass rendering did
not change. This client-only experiment would not have shortened the
hosted HTTP p95 in the first place.

### Compare two and four workers on two app cores

This local diagnostic froze `6c426fc` in both modes. It predates the latest
Audit interface and does not test a hosted or proxy load. Four workers with
four page slots each were compared with two workers with eight slots each.
Both used the same native per-worker listener, app cores 0–1, PostgreSQL
core 2 and driver core 3. The processes still shared the same four-CPU Cloud
quota. Each mode served the same 500 signed pages per arm and all 2,000
requests succeeded. The timed pages did not overlap agent or Teams work.

The live checks verified 16 total page slots, 32 maximum world-store
connections and 32 maximum named and governed-store connections. Setup
pools closed before the serving workers started. Each worker exercised
its configured slot cap. The per-pool minimum stayed at one connection,
so warm occupancy could still differ across layouts. Page counts were
pinned at 125 per worker in the four-worker mode and 250 in the two-worker
mode, with the same 167/167/166 route totals.

| Local HTTP p95 | Four workers A | Two workers A | Four workers B | Two workers B |
| --- | ---: | ---: | ---: | ---: |
| Home | 6.200 s | 7.760 s | 6.734 s | 7.650 s |
| Outside agents | 6.151 s | 7.726 s | 6.715 s | 7.613 s |
| Approvals | 6.090 s | 7.715 s | 6.719 s | 7.637 s |
| Worst route | 6.200 s | 7.760 s | 6.734 s | 7.650 s |

Worst-route p95 was 25.2% and 13.6% slower with two workers. Median
Approvals slot hold increased by 75.2 and 40.5 ms. Median worker dispatch
and resume were slower across the routes in both orders. The median measured
pool checkout was at most 0.187 ms and fell on all routes in both pairs.
App worker CPU shifted by +0.49 and −0.49 seconds and no shared-limit throttling was
observed. The slowest same-request tails spent at least 93.3% of their time
waiting for a page slot. This rejects the two-worker layout in this local
setup. It does not settle how the production listener behaves with a
realistic warm upstream pool, or change the current deployment defaults.

One remaining local hypothesis is an opt-in compact Approvals view. Preserve
the canonical full list and its existing `#approval-N` bookmarks, even
without JavaScript. In a compact view keep the same authorization checks,
exact totals and order. A short list can open a fresh exact native review
before it offers any decision. Compare the time to a usable queue and the
time to the full requested card so that moving work behind a click does
not count as a speed gain. This is a hypothesis, not an implemented view
or a substitute for the hosted test.

### Open a known approval without loading the queue

The local comparison used the same signed reviewer and exact pending request
in a 26-card fixture. The control loaded the full queue and its existing
fragment. Candidate `238fd4f` loaded only the current authorized record and
the same native card and controls. No existing link was changed.

Installed Chromium timing compared `4e410c7`, `238fd4f`, `238fd4f`, then
`4e410c7` on the same saved SQLite fixture. There were 32 measured visits
per device per arm with the same warmup. Time ended when the target was in
view and the correct controls were usable. No timed visit wrote a decision,
requested the waiting count, or contacted an external service.

| Local decision-ready p95 | Full queue A | Exact review A | Full queue B | Exact review B |
| --- | ---: | ---: | ---: | ---: |
| Desktop | 484 ms | 343 ms | 551 ms | 362 ms |
| Mobile | 518 ms | 318 ms | 553 ms | 317 ms |

The exact card was ready 29–34% sooner on desktop and 39–43% sooner on mobile.
The compressed document p95 fell from about 8.8 KB to 5.7 KB. A separate
browser workflow verified keyboard navigation and Cancel, same-origin
decision, an interrupted reply, and the saved decision after restart. These
are local, serial timings for opening a known request. They do not measure
queue browsing, mixed traffic, or a Round 4 gate.

Separate native PostgreSQL runs used four pinned workers across two app
cores, a restricted database login with row-level security, and a signed
document on the same warmed connection in both orderings. With one card,
exact review saved 1.73 ms mean worker CPU in the first order and used
0.78 ms more in reverse. This did not show a consistent gain for a sparse
queue. With 26 cards, the exact response checks and operation counts passed,
but the counter observer check differed by 1.15 ms (10.8%) on the exact
route. This exceeded the limits of 0.75 ms and 10%. No timing block ran.

A separate 26-card calibration removed the counters and used an independent
process CPU clock across 1,024 signed control documents. In the untraced
batches, whole-worker mean CPU per document fell from 29.16 to 17.96 ms
and from 25.69 to 16.83 ms in opposite orders. This metric includes all
worker threads and is not the per-request offloaded CPU measurement.
The lean observer still added 2.01 ms in one full-queue control comparison,
which exceeded the 0.75 ms limit. The formal offloaded timing blocks did
not run and no PostgreSQL HTTP p95 was accepted. The untraced CPU and
browser changes are promising local evidence, not release qualification.

The follow-up ran the unmodified native dashboard from `238fd4f`. It used
client clocks through the full HTTP body and worker CPU counters from the
kernel. There were no in-app timing hooks. Each mode used the same four
native workers and signed, warmed connections. Each of eight batches had
128 documents, evenly spread across workers, for 1,024 in total. Both
populations used encrypted PostgreSQL with row-level security. Response
checks confirmed the same authorized card. The full queue preserved its
counts, and no request failed or overlapped with agent or Teams traffic.

| Local measure | Full queue A | Exact review A | Full queue B | Exact review B |
| --- | ---: | ---: | ---: | ---: |
| 26 cards, HTTP p95 | 46.85 ms | 28.30 ms | 53.82 ms | 37.57 ms |
| 26 cards, mean whole-worker CPU per document | 26.17 ms | 15.06 ms | 30.65 ms | 17.39 ms |
| One card, HTTP p95 | 68.25 ms | 32.08 ms | 33.31 ms | 29.99 ms |
| One card, mean whole-worker CPU per document | 22.42 ms | 16.79 ms | 17.67 ms | 15.91 ms |

With 26 cards, direct review lowered HTTP p95 by 30–40% and used 11.11–13.26
ms less whole-worker CPU per document. It passed both orders' predeclared
latency and CPU gates. With one card it stayed within both nonregression
limits. The wider variation in the sparse full queue is not evidence of a
general small-queue speedup. No shared CPU throttling was observed. This
qualifies opening a known request in the local setup. It does not measure
ordinary queue visits, mixed traffic, the earlier request-offload metric,
or the hosted 5.19-second result.

### Read the native Approvals queue and governance votes together

The display-only PostgreSQL draft `d4de60c` collects pending approvals
and approved votes for governance cards in the same database snapshot.
Normal permission and content checks still apply. Visible private cards
can still use the separate authorized vote read. Neither exact review
nor approval writes use the combined path.

A separately instrumented signed 26-card queue read proved that the
approval-specific pool checkouts went from two to one, with the same
rendered response. The timed native comparison had no observer in the
request path. It ran `a76180b`, `d4de60c`, `d4de60c`, and `a76180b` for
each population, with four native workers on two cores and separately
pinned PostgreSQL and driver cores under the shared cap. Both fixtures
used restricted encrypted PostgreSQL with forced row-level security.
Each arm completed 64 serial full HTML responses, 16 per worker.

| Local full-queue measure | Baseline A | Candidate A | Baseline B | Candidate B |
| --- | ---: | ---: | ---: | ---: |
| One card, HTTP p95 | 62.63 ms | 66.78 ms | 82.02 ms | 33.40 ms |
| 26 cards, HTTP p95 | 44.79 ms | 51.44 ms | 37.26 ms | 85.91 ms |
| 26 cards, mean whole-worker CPU per response | 23.78 ms | 26.64 ms | 22.50 ms | 31.48 ms |

The one-card responses stayed within the predeclared nonregression
margin. The 26-card p95 rose in both orders, missing the target of at
least 5 ms and 10% faster in each pair. Whole-worker CPU also rose
in both large-queue pairs. A lower checkout count did not make the
page faster. This did not attribute the extra CPU to PostgreSQL,
permission checks, projection or rendering. Check those costs
separately before changing the query again.

All 512 responses matched the expected signed queue bodies. Exact
review and role refusals matched in separate untimed checks. The
durable approvals, votes, outbox and issued sessions stayed unchanged
through timing. No shared-limit throttling was observed. The fixtures
and ports were cleared, the comparison was not repeated, and the
draft stayed off the preview. This did not measure browser paint,
mixed traffic or current hosted Round 4 qualification.

#### Separate the Approvals query from page rendering

The follow-up ran fresh signed in-process TestClient requests against
`58b7925` (the same product code as `a76180b`) and `d4de60c`. It reused
the strict encrypted PostgreSQL fixture shape with 26 governance
cards and four genuine pending first votes. Each A/B/B/A arm completed
24 requests without instrumentation and 24 with fixed phase timers.
All 192 rendered the same expected card bodies, with no change to
approvals, votes, outbox or issued sessions. The separate native
bootstrap checked signed roles and exact-review parity before sampling.

The phase comparison **failed calibration**. The first two arms fell
outside the preset median process CPU and complete-response wall
margins. One baseline's instrumented median was 94.36 ms lower than
its bare median. The first candidate's was 6.41 ms higher. The reverse
pair stayed within both margins. This shows that the two blocks did
not stay comparable in both orders. It does not identify the cause
of the variation or invalidate the earlier native HTTP result.

| Median phase in the better-matched reverse pair | Baseline | Joined draft |
| --- | ---: | ---: |
| Approval reads, inclusive elapsed | 8.94 ms | 5.28 ms |
| Approval reads, inclusive thread CPU | 4.29 ms | 2.76 ms |
| Approval PostgreSQL transactions, inclusive elapsed | 6.74 ms | 3.37 ms |
| Approval card model assembly, including progress | 8.42 ms | 4.39 ms |
| Jinja rendering, elapsed | 3.01 ms | 3.01 ms |

These are nested phases, not costs to add or subtract across medians.
The observed read path issued six driver execute calls before and three
in the draft, including setup calls. That is neither a wire round-trip
count nor PostgreSQL server CPU. The new authorization check took
about 0.015 ms in this pair. The observed direction was less client-side
read work, with no evidence that rendering or that added check explains
the native slowdown. Keep the draft held. A same-scope server plan check
is the narrower next way to test for repeated database probes, without
repeating the earlier HTTP comparison.

An initial setup failed before requests due to a missing import. The
corrected diagnostic kept the same data shape, clocks and limits.
Both disposable fixtures were cleared. No app or preview code changed.

#### Check the Approvals plans inside PostgreSQL

The separate database-only run compared the exact original pending
and vote statements in `58b7925` (current product code) with the held
`d4de60c` joined statement, in two fixed execution orders. The fresh
synthetic fixtures used encrypted cards and signed first votes. The
same restricted runtime login, transaction workspace and forced
row-level security applied to the approvals and votes in each case.
The decoded cards and votes matched, and the saved rows and audit bytes
stayed unchanged. No app or browser started for this diagnostic.

| Cards | Original two executor times, summed | Joined executor time |
| --- | ---: | ---: |
| 26, original first | 0.357 ms | 0.687 ms |
| 26, joined first | 0.130 ms | 0.126 ms |
| 1, original first | 0.079 ms | 0.052 ms |
| 1, joined first | 0.098 ms | 0.316 ms |

Both 26-card plans made 26 signoff primary-key probes and one tenant
index scan for the row-level policy. The joined statement used 26
in-memory sorts where the original vote query used one incremental
sort. The original statements hit 39 and 36 shared buffers in total
and the join hit 34 in each order. There were no disk reads. The
suspected increase in signoff probes did not occur, and the executor
differences were sub-millisecond and changed direction. This does
not explain the earlier full-page latency or worker CPU regression.
Leave the join held. There is no evidence here to justify a grouped
rewrite of this query.

The first fixture setup stopped without running any plans. The fresh
database-only setup followed the two fixed orders and kept all 12
allowlisted plans. The fixture and ports were cleared. These are
PostgreSQL executor times, not query round trips, browser time or a
Round 4 qualification run.

### Format only the Audit rows needed for the current page

The list still decodes the whole bounded tail and checks read warnings, row
limits, and duplicate signed entry hashes. Once it has enough matches for
the requested page and one to show that another page exists, candidate
`c56b29c` stops formatting rows the user will not see. Export and exact
entry verification still take their original paths.

The local comparison uses `e3753db` and `c56b29c` against the same two sealed,
signed day files, restricted PostgreSQL login, and signed sessions. Before
timing, it compares first and second pages, rare filters, exact links, and
role and error cases. Baseline-to-baseline, candidate-to-candidate, and
cross-build controls found no unexplained content changes. The only
response fields normalized for comparison are the random CSP nonce and
the changing server clock that the sign-in timer reads. Session expiry,
permissions, requests, and rendered Audit content still have to match.

All 18 parity controls passed. The plain HTTP comparison then completed
512 signed, gzip-compressed first-page requests, split across four opposed
arms. Each population contributed 64 requests per arm, 16 per native
worker. The client timed the full response body and the kernel supplied
worker CPU. Nothing was timed inside the app. Neither the sealed ledger
bytes nor the worker affinity changed, and no CPU throttle period was seen.

| Local measure | Baseline A | Candidate A | Baseline B | Candidate B |
| --- | ---: | ---: | ---: | ---: |
| 1,000 rows, HTTP p95 | 77.87 ms | 63.33 ms | 96.46 ms | 70.75 ms |
| 10,000 rows, HTTP p95 | 739.01 ms | 597.04 ms | 750.52 ms | 521.28 ms |
| 10,000 rows, mean worker CPU per document | 589.28 ms | 424.91 ms | 585.09 ms | 411.03 ms |

The candidate saved 142–229 ms at the larger population's HTTP p95 and
used 28–30% less worker CPU. Both 1,000-row nonregression checks passed.
The 10,000-row improvements were 19.21% and 30.54%, so the first order
missed the predeclared requirement of at least 20% and 10 ms in both
orders. The candidate stayed isolated. No mixed workload or hosted speed
improvement was measured. On a 10,000-row day more than 400 ms of mean
worker CPU remained. Attribute the bounded tail read, decryption, JSON
decoding, and response work separately before choosing the next change.

The strongest source-level candidate is the backwards tail scan. Each
chunk recounts newlines in the accumulated suffix and copies that suffix
again to add the older chunk. The cost can grow faster than the retained
data. Test counting newlines per chunk and assembling the same suffix
once. Keep the read bounds, snapshot validation, and handling of incomplete
or malformed rows. The list does not verify the whole signature chain, so
the remaining CPU is not evidence of an expensive full-day chain check.

### Assemble the same bounded Audit tail once

Candidate `f63a562` combines the Audit list lookahead with a tail reader
that counts bytes and newlines per chunk, then joins the same chunks once.
It does not read fewer rows or authenticate less data. The read order and
byte limits, snapshot validation, incomplete-row handling, and signed-entry
checks are unchanged. A clean comparison against the previously running
`e3753db` runtime measures the two changes together. It does not measure
the reader change by itself.

The second local run repeated the normalized full-response checks and
four-arm A–B–B–A procedure with a new sealed 1,000- and 10,000-row fixture.
All 18 parity cases and 512 signed gzip documents passed, with 16 per
worker per batch. As before, the driver timed the complete response and the
kernel supplied whole-worker CPU. No shared CPU throttling was recorded.

| Local measure | Baseline A | Combined A | Baseline B | Combined B |
| --- | ---: | ---: | ---: | ---: |
| 1,000 rows, HTTP p95 | 87.06 ms | 64.98 ms | 127.73 ms | 90.43 ms |
| 10,000 rows, HTTP p95 | 777.90 ms | 180.82 ms | 1,096.34 ms | 195.36 ms |
| 10,000 rows, mean worker CPU per document | 598.47 ms | 128.47 ms | 657.05 ms | 141.67 ms |

At 10,000 rows, p95 was 77–82% lower and all timing gates passed. Both
1,000-row nonregression checks passed. The under-200 ms p95 is for this
local serial first-page Audit fixture only. Browser paint, mixed workloads,
other routes, and the hosted 5.19-second result are not covered.

### Skip formatting obvious nonmatches in filtered Audit lists

The Audit index still reads the same bounded tail and checks unreadable
days and duplicate signed hashes before filtering. Candidate `5121b5f`
uses the existing displayed Group and ordinary Agent fields to skip
formatting obvious nonmatches. Person matching, private expiry display,
exports and explicit signature verification keep their existing paths.

The comparison against `e28af37` uses the same closed 1,000- and 10,000-row
signed days and restricted, encrypted PostgreSQL fixture. The rare agent
matches three older rows in each day. Ordinary date-only first pages are
the nonregression controls. Before timing, both builds had to match the
normalized signed responses, including the ordered rows, verified links,
pagination, role refusals and unreadable or duplicate cases. Only the CSP
nonce and the changing server clock in session metadata were normalized.

Four serial arms use baseline, candidate, candidate, then baseline.
The last two reverse the cell order. Each cell takes 64 full gzip
responses, 16 per native worker. The worker CPU interval excludes liveness
and ownership probes. The fixture uses the same signed sessions and
attests that their recorded activity did not change. The local gate is at
least 20% and 10 ms lower p95 in both 10,000-row rare pairs, with no control
regression beyond the larger of 10% or 5 ms.

All 24 untimed response controls and all 1,024 ordered, signed page reads
passed. Each arm kept the same sessions and sealed ledger bytes. The shared
cgroup recorded no throttling during the measured blocks.

| Local case | HTTP p95 in order 1 | HTTP p95 in order 2 | Mean worker CPU per page in order 1 | Mean worker CPU per page in order 2 |
| --- | ---: | ---: | ---: | ---: |
| 1,000 rows, rare Agent | 54.55 → 98.26 ms | 59.74 → 53.88 ms | 44.1 → 40.5 ms | 40.6 → 33.3 ms |
| 1,000 rows, date only | 114.21 → 78.64 ms | 78.33 → 67.81 ms | 47.2 → 40.7 ms | 46.4 → 42.3 ms |
| 10,000 rows, rare Agent | 291.79 → 194.49 ms | 280.58 → 255.86 ms | 224.8 → 126.8 ms | 226.6 → 150.4 ms |
| 10,000 rows, date only | 145.16 → 180.53 ms | 136.27 → 154.54 ms | 108.2 → 117.2 ms | 111.9 → 115.4 ms |

The candidate used 34–44% less worker CPU for the 10,000-row rare filter.
Its HTTP p95 fell 33% in one order and 9% in the other, so only the first
pair met the rare-page gate. The 1,000-row rare filter also missed its first
nonregression check, and both 10,000-row date-only controls missed theirs.
An ordinary page with no Group or Agent filter does not use the new
selection logic. These observations do not attribute the control misses
to a specific cause. The candidate was kept out of the running preview
and the measured comparison was not retried. Both owned ports and the
disposable fixture were cleared.

This measures full local HTTP responses and worker CPU for serial Audit
requests, not browser paint, mixed workloads or the hosted speed gates.
Before another product comparison, attribute the residual bounded read,
authenticated decode and parsing separately from row selection and
formatting. Do not change reader warnings or signed exact-link checks to
reduce work.

A separate in-process probe on the candidate used a fresh 10,000-row signed
day sealed as one authenticated blob. It ran five calls per case with and
without phase wrappers. In the wrapped samples, the full tail read used
about 64 ms of median CPU out of 86 ms for the rare filter and 75 ms for
date only. The tail's 38–39 ms residual includes JSON parsing, validation
and call overhead. Description and raw-field formatting together used
about 0.2 ms for the rare filter and 1.4 ms for date only. The probe kept
the same selected records and signed-link checks and removed its synthetic
data. It did not run HTTP, reproduce app worker scheduling or explain the
date-only p95 misses. Check the retained read and validation path before
doing more display optimization.

### Reduce parser overhead without reading fewer Audit rows

An isolated process used the `eccdaef` reader and two standard-library
parser variants on the same closed, signed 10,000-row day. It compared
36 complete tail calls, with six paired observations in each order for
each variant. All returned records and read reports matched. Tests kept
ordinary and duplicate-field-checked rows on their existing paths and
compared the native page rows and signed exact links. They covered BOM,
non-JSON whitespace, incomplete and malformed records, UTF-8 and read bounds.

Reusing ordinary decoders alone saved 3.9 and 4.3 ms on paired median
tail CPU, but missed 5% in one order. The column-one object variant
saved 5.6 and 14.4 ms (7.8% and 16.8%), exceeding the diagnostic
requirement of at least 3 ms and 5% in both orders. It uses the standard
object decoder and still checks that the whole line is valid JSON. The
same strict second parse still checks exact-link candidates for duplicate
fields. The comparison did not run HTTP or replace a missed latency gate.

#### Audit index decoder in native HTTP

The separate list-only draft `2ca1d5f` uses the object decoder in the
list reader. It does not include the display prefilter or the signed-link
counter draft. A four-arm comparison ran `efee7b1`, `2ca1d5f`, `2ca1d5f`,
then `efee7b1`. The two retained signed days had 1,000 and 10,000 rows,
sealed in the original whole-blob format. Each arm read both the rare
Agent and date-only views serially, 64 full gzip responses per view and
16 per pinned native worker. The app, restricted PostgreSQL and driver
used two, one and one local cores, respectively, under the shared cap.

| Local full-response p95 | Baseline A | Candidate A | Baseline B | Candidate B |
| --- | ---: | ---: | ---: | ---: |
| 1,000 rows, rare Agent | 57.94 ms | 88.76 ms | 94.72 ms | 49.94 ms |
| 1,000 rows, date only | 64.35 ms | 59.67 ms | 80.26 ms | 62.87 ms |
| 10,000 rows, rare Agent | 450.05 ms | 233.46 ms | 276.28 ms | 340.01 ms |
| 10,000 rows, date only | 139.49 ms | 145.99 ms | 221.63 ms | 233.46 ms |

The 10,000-row date-only view missed the required p95 improvement in
both orders. Mean whole-worker CPU per date-only response went from
112.53 to 103.89 ms and from 134.27 to 131.94 ms. The rare view went from
247.51 to 206.19 ms and from 227.27 to 249.48 ms. Thus neither the 5 ms
CPU confirmation across both large views and both orders nor the p95
nonregression across all views passed. The isolated parser CPU result
did not translate into a dependable native page speedup.

All 1,024 timed responses preserved the ordered records and expected
signed links. The 24 untimed comparisons checked pagination, filters,
exact links and refusal outcomes. Issued sessions and the encrypted
day files stayed unchanged. Explicit Verify was checked separately
in signed Chromium, not timed. No shared-limit throttling was observed.
The fixture and ports were cleared, the complete comparison was not
repeated, and the draft stayed off the preview. No mixed, browser-paint
or hosted Round 4 latency is qualified by this comparison.

### Reuse the strict decoder for exact Audit entry reads

An exact-entry read still parses every visited line in its bounded
snapshot, refuses duplicate fields, and leaves whole-day signature
verification on its existing path. Draft `9e1dc43` moves creation of the
strict standard-library JSON decoder out of the per-line work. It is
local to that exact-entry read, not shared across requests.

A separate in-process comparison loaded the two exact reader versions
against the same 10,000-row signed, sealed synthetic day. The rest of the
runtime was identical. The whole-day Verify path ran for correctness
before timing. Missing and invalid duplicate-field results matched, and
the sealed bytes did not change. In four opposite-order blocks of six
exact lookups, median CPU fell from 94.4 to 76.4 ms and from 93.9 to
78.9 ms. This is about 15–18 ms less CPU for exact lookups on this
fixture. It does not measure HTTP, browser waiting, or Verify duration.

#### Full HTTP response for opening an exact Audit entry

A separate matched comparison ran the native `eccdaef` and `660fa70`
builds in baseline, candidate, candidate, baseline order. It timed one
ordinary signed isolation entry on the same 10,000-row encrypted day.
The four workers stayed on two local cores, with restricted PostgreSQL
on a third core and the driver on a fourth. Each arm recorded 64 serial
responses through the full gzip body, 16 per original worker connection.
The driver and services shared the workspace's four-CPU cap. There were
no observed throttling periods in the timed windows.

| Exact Audit open | Baseline A | Candidate A | Baseline B | Candidate B |
| --- | ---: | ---: | ---: | ---: |
| HTTP median | 118.16 ms | 100.77 ms | 117.19 ms | 99.71 ms |
| HTTP p95 | 152.73 ms | 112.34 ms | 140.56 ms | 118.79 ms |
| Mean whole-worker CPU per response | 116.34 ms | 92.79 ms | 112.99 ms | 93.90 ms |

The p95 reductions were 40.39 ms (26.4%) and 21.77 ms (15.5%). Both
exceeded the predeclared 10 ms and 10% minimums. Whole-worker CPU also
fell in both orders. All 256 timed responses matched the authorized
record content and original connections. The signed browser session
records and retained ciphertext stayed unchanged.

The 14 untimed comparisons matched the native list link, each signed
auditor's result, explicit whole-day Verify, and access and error
responses. The first setup stopped before timing because it expected the
record handler's private cache directive on the generic viewer denial.
Global page visibility refuses that viewer before the handler and the
response has `no-store` and no entry details. The fresh setup checked
that exact refusal in both builds and kept `private, no-store` on the
authorized entry and route-rendered refusals. No timing was discarded or
rerun. The test database, worker groups and ports were cleaned up.

This qualifies serial opening of the exact entry in the local fixture.
It does not measure Audit list or Verify latency, browser paint, mixed
traffic, or the current release against the hosted Round 4 speed gates.

### Remove a worker hop from the heartbeat reply

Draft `2704f68` leaves authentication, the rate check and the heartbeat
decision unchanged. FastAPI can validate the small reply on the request
task instead of dispatching response validation to a second worker.
A separate diagnostic wave measured that path on FastAPI 0.165.0,
Starlette 1.10.0 and AnyIO 4.16.0. Each baseline arm dispatched response
validation for all 16 observed heartbeats, and each candidate arm for
none. All 64 still ran the heartbeat core on a worker. Baseline validation
queue p95 was 43.63 and 111.37 ms. Validation work itself was below 0.4 ms
at p95. The diagnostic return-to-response tail moved in opposite directions.

The main comparison ran `efee7b1`, `2704f68`, `2704f68`, and `efee7b1`.
Four native workers each used the normal 16-worker-thread admission limit.
The app used two local cores, restricted encrypted PostgreSQL a third,
and the driver a fourth. Each arm completed 64 serial heartbeats and
eight bursts of 80 original requests. Each burst had 16 heartbeats,
eight Home reads, eight Outside agents reads and 48 Approvals API reads.
Original native connections, complete replies and scoped durable run
records were checked. An independent check exercised missing credentials,
wrong-owner refusal and emergency stop without refreshing the run.

| Local HTTP p95 | Baseline A | Candidate A | Baseline B | Candidate B |
| --- | ---: | ---: | ---: | ---: |
| Heartbeat, mixed | 970.98 ms | 769.98 ms | 1,017.59 ms | 843.36 ms |
| Heartbeat, serial | 25.34 ms | 22.57 ms | 23.08 ms | 69.89 ms |
| Home, mixed | 1,093.15 ms | 1,003.44 ms | 1,180.92 ms | 959.93 ms |
| Outside agents, mixed | 890.78 ms | 611.18 ms | 971.29 ms | 751.74 ms |
| Approvals API, mixed | 918.73 ms | 769.46 ms | 1,114.40 ms | 854.18 ms |

The measured mixed heartbeat p95 was 20.7% and 17.1% lower. **The
comparison did not qualify the draft.** Every original client header write
completed within 120 ms of release, but in the reverse pair the p95 send
positions drifted by 31.64–37.20 ms across the routes, beyond the fixed
30 ms match limit. Serial p95 also exceeded the permitted regression.
Serial medians were slightly lower in both orders. The sample does not
attribute the reverse serial tail to a specific cause. No throttling was
seen in the timed intervals.

One earlier setup failed before recording any timings. The complete
comparison was not repeated after the miss. The test database, workers,
ports and private fixture inputs were cleaned up. This is a bounded local
diagnostic, not a current Round 4 or hosted result. Keep the draft off the
preview. Improve placement and tail measurement before considering a
new candidate, without weakening the existing stop and expiry behavior.

### Place the same 211 original requests in one release window

One ordered local comparison ran the original warmed-page driver and
the prepared-workflow overlay against the same frozen application
revision (`65f7def`). Both released the same 200 signed page requests
on their original warm connections, ten live starts and one signed
Teams decision. The eleven workflow connections stayed cold. The
overlay prepared their request objects and parked each continuation
before the common release. The original 200 ms first-write requirement
was unchanged. App, database and driver shared the workspace's
four-effective-CPU cap on separately pinned cores.

| Original first writes within 200 ms | Control | Prepared workflow requests |
| --- | ---: | ---: |
| Home | 56 / 56 | 41 / 56 |
| Outside agents | 56 / 56 | 40 / 56 |
| Approvals | 56 / 56 | 40 / 56 |
| Audit | 32 / 32 | 24 / 32 |
| Live starts and Teams | 0 / 11 | 0 / 11 |
| Total | 200 / 211 | 145 / 211 |

Both arms recorded all 211 original HTTP/1.1 header writes. The last
completed at 203.60 ms in the control and 214.37 ms with the overlay.
For the ten live starts, the median client interval from task offer
to the TCP-start callback moved from 80.78 to 75.34 ms. The median
from TCP-start to TCP-complete moved from 37.80 to 51.65 ms. Those
callbacks include driver scheduling and are not network handshake or
server processing times. One ordered pair does not identify the cause
of the variation. Neither arm passed, and the overlay was not adopted.

Both arms verified the 200 complete signed pages on their original
native worker connections, the ten live terminals and the Teams
decision. Each produced the expected signed start, finish, episode,
charge and decision receipts. Fresh restricted PostgreSQL reads and
clean native restart confirmed the persisted outcomes. The first
overlay invocation stopped at the port check before launching work.
The fresh byte-identical copy ran after the ports cleared. No measured
arm was retried, and the original fixture data and ports were cleared.

This was a client submission diagnostic, not a page or browser
latency comparison. Neither the control nor the overlay qualifies
Round 4. A reliable next mixed comparison needs separate load-driver
capacity alongside the documented app and PostgreSQL resource budgets.
