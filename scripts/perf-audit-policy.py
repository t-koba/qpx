#!/usr/bin/env python3
"""Run the in-job validity/regression policy or check recorded measurements."""
import argparse
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "lib"))
from perf_policy import (
    ROOT,
    InconclusiveCandidate,
    InconclusiveReference,
    RetryableInvalid,
    assessment,
    bounded_measure,
    consistent,
    evaluate,
    exit_code,
    http2_aggregate,
    load_baseline,
    load_jsonl,
    matches,
    objectives,
    summary,
    validate,
    write_json,
    write_jsonl,
)
from perf_records import collect_ratios, fail, number

ORDER = [["current", "previous"], ["previous", "current"], ["current", "previous"]]
# Counterbalanced schedule for the second confirmation session: starting
# with the previous binary decorrelates a benchmark-position (slot)
# effect from a binary effect across sessions. Limits are unchanged.
MIRRORED_ORDER = [["previous", "current"], ["current", "previous"], ["previous", "current"]]
# Match the accepted 1 MiB/m=1 client topology; keep the m=100 lane's
# accepted one-connection/one-thread multiplexed setup unchanged.
HTTP2_DIAGNOSTIC_ENV = {
    "QPX_HTTP2_COMPARE_" + key: value for key, value in {
        "CONCURRENCY": "64", "CLIENT_THREADS": "4",
        "MULTIPLEX_CONCURRENCY": "1", "MULTIPLEX_CLIENT_THREADS": "1",
        "TARGET_DURATION_SECONDS": "10",
    }.items()
}
DIAGNOSTIC_NOTICE = (
    "diagnostic_only: does not satisfy or override CI acceptance gates; "
    "this comparison alone cannot establish causal stream-limit effects."
)


CONFIRMATION_DIR_NAME = "paired-confirmation"


def confirmation_metric_names(misses):
    """Return the metric name (first token) of each paired miss string."""
    names = []
    for miss in misses or []:
        if not isinstance(miss, str):
            continue
        parts = miss.split()
        if parts:
            names.append(parts[0])
    return names


def needs_confirmation(result, diagnostic):
    """A paired REGRESSED result needs one confirmation, except diagnostics."""
    return (not diagnostic
            and result.get("assessment") == "paired"
            and result.get("status") == "REGRESSED")


def _pooled_confirmation_verdict(first, confirmation, limits):
    """Pooled verdict over candidate + confirmation rounds, or None.

    Returns (ratios, pooled_rounds, misses, beyond_counts) when both
    samples carry per-round ratios for every paired metric and limits
    are known; otherwise None so the caller falls back to the
    option-A verdict. A metric misses only when the pooled median
    misses, at least all-but-two pooled rounds lie beyond the limit,
    and either at least all-but-one rounds lie beyond the limit or
    the median's excess beyond the limit exceeds the worst round's
    shortfall inside it. Both extra conditions are what make the
    rule sound under conditional sampling: the confirmation sample
    is drawn only after a first miss, so the pooled median alone is
    biased by the selected first sample (in an exhaustive
    symmetric-noise enumeration centered at the limit it rejects
    more often than the two-sample median rule it replaced). The
    pervasiveness path keeps sustained misses at full sensitivity,
    and the magnitude path keeps a reproducible severe median
    regression visible even when two rounds fall inside the limit,
    while a borderline split of rounds still clears.
    """
    metrics = (("throughput_ratio", "min_throughput_ratio", "min"),
               ("cpu_efficiency_ratio", "min_cpu_efficiency_ratio", "min"),
               ("p99_latency_ratio", "max_p99_latency_ratio", "max"))
    first_rounds = first.get("per_round_ratios")
    conf_rounds = confirmation.get("per_round_ratios")
    if not isinstance(first_rounds, list) or not isinstance(conf_rounds, list):
        return None
    if not first_rounds or not conf_rounds:
        return None
    ratios = {}
    pooled_rounds = []
    for rounds in (first_rounds, conf_rounds):
        pooled_rounds.extend(rounds)
    misses = []
    beyond_counts = {}
    for metric, limit_field, direction in metrics:
        try:
            limit = float(limits[limit_field])
            values = [float(round_[metric]) for round_ in pooled_rounds]
        except (KeyError, TypeError, ValueError):
            return None
        if direction == "min":
            beyond = sum(1 for value in values if value + 1e-12 < limit)
        else:
            beyond = sum(1 for value in values if value > limit + 1e-12)
        beyond_counts[metric] = beyond
        values.sort()
        mid = len(values) // 2
        median = values[mid] if len(values) % 2 else (values[mid - 1] + values[mid]) / 2
        ratios[metric] = median
        median_misses = ((direction == "min" and median + 1e-12 < limit)
                         or (direction == "max" and median > limit + 1e-12))
        if direction == "min":
            magnitude_misses = (limit - median) > (values[-1] - limit)
        else:
            magnitude_misses = (median - limit) > (limit - values[0])
        if median_misses and beyond >= len(values) - 2 and (beyond >= len(values) - 1 or magnitude_misses):
            misses.append(f"{metric} {median:.6f} {'<' if direction == 'min' else '>'} {limit:.6f}")
    return ratios, pooled_rounds, misses, beyond_counts


def resolve_paired_confirmation(first, confirmation, limits=None):
    """Apply the confirmation verdict without changing thresholds.

    When limits are known and both samples carry per-round ratios, the
    verdict pools all candidate + confirmation rounds against the same
    paired limits: REGRESSED only when a metric's pooled median
    misses pervasively (see _pooled_confirmation_verdict), otherwise
    PASSED with the candidate misses kept visible as
    ``unconfirmed_misses``. Without pooled data the option-A rule
    applies: REGRESSED is final only when the same metric misses in
    both samples, and a PASSED or disjoint-metric confirmation clears
    the candidate. An invalid confirmation (INCONCLUSIVE/ERROR and any
    other non-decisive status) never clears a valid first regression.
    """
    first_misses = list(first.get("misses", []) or [])
    first_metrics = set(confirmation_metric_names(first_misses))
    status = confirmation.get("status")
    raw_misses = confirmation.get("misses", [])
    conf_misses = list(raw_misses) if isinstance(raw_misses, list) else []

    def metric_of(miss):
        parts = miss.split() if isinstance(miss, str) else []
        return parts[0] if parts else ""

    pooled = None
    if limits is not None and status in ("PASSED", "REGRESSED"):
        pooled = _pooled_confirmation_verdict(first, confirmation, limits)
    if pooled is not None:
        ratios, pooled_rounds, pooled_misses, beyond_counts = pooled
        pooled_metrics = sorted({metric_of(m) for m in pooled_misses})
        confirmation_obj = {
            "status": status,
            "misses": conf_misses,
            "confirmed_metrics": pooled_metrics,
            "attempt": confirmation.get("attempt"),
            "different_metric_misses": [m for m in conf_misses if metric_of(m) not in first_metrics],
            "ratios": confirmation.get("ratios"),
            "per_round_ratios": confirmation.get("per_round_ratios"),
            "pooled_ratios": ratios,
            "pooled_per_round_ratios": pooled_rounds,
            "pooled_beyond_limit_rounds": beyond_counts,
        }
        if pooled_misses:
            return {**first, "status": "REGRESSED", "misses": pooled_misses,
                    "unconfirmed_misses": [m for m in first_misses if metric_of(m) not in pooled_metrics],
                    "candidate_ratios": first.get("ratios"),
                    "candidate_per_round_ratios": first.get("per_round_ratios"),
                    "ratios": ratios, "per_round_ratios": pooled_rounds,
                    "confirmation": confirmation_obj}
        return {**first, "status": "PASSED", "misses": [],
                "unconfirmed_misses": first_misses,
                "candidate_ratios": first.get("ratios"),
                "candidate_per_round_ratios": first.get("per_round_ratios"),
                "ratios": ratios, "per_round_ratios": pooled_rounds,
                "confirmation": confirmation_obj}
    if status == "REGRESSED":
        conf_metrics = set(confirmation_metric_names(conf_misses))
        confirmed = sorted(first_metrics & conf_metrics)
        confirmed_set = set(confirmed)
        confirmed_misses = [m for m in first_misses if metric_of(m) in confirmed_set]
        unconfirmed = [m for m in first_misses if metric_of(m) not in confirmed_set]
        different = [m for m in conf_misses if metric_of(m) not in first_metrics]
        confirmation_obj = {
            "status": "REGRESSED",
            "misses": conf_misses,
            "confirmed_metrics": confirmed,
            "attempt": confirmation.get("attempt"),
            "different_metric_misses": different,
            "ratios": confirmation.get("ratios"),
            "per_round_ratios": confirmation.get("per_round_ratios"),
        }
        if confirmed:
            return {**first, "status": "REGRESSED", "misses": confirmed_misses,
                    "unconfirmed_misses": unconfirmed, "confirmation": confirmation_obj}
        return {**first, "status": "PASSED", "misses": [],
                "unconfirmed_misses": first_misses,
                "candidate_ratios": first.get("ratios"),
                "candidate_per_round_ratios": first.get("per_round_ratios"),
                "ratios": confirmation.get("ratios", first.get("ratios")),
                "per_round_ratios": confirmation.get("per_round_ratios", first.get("per_round_ratios")),
                "confirmation": confirmation_obj}
    if status == "PASSED":
        confirmation_obj = {
            "status": "PASSED",
            "misses": [],
            "confirmed_metrics": [],
            "attempt": confirmation.get("attempt"),
            "different_metric_misses": [],
            "ratios": confirmation.get("ratios"),
            "per_round_ratios": confirmation.get("per_round_ratios"),
        }
        return {**first, "status": "PASSED", "misses": [],
                "unconfirmed_misses": first_misses,
                "candidate_ratios": first.get("ratios"),
                "candidate_per_round_ratios": first.get("per_round_ratios"),
                "ratios": confirmation.get("ratios", first.get("ratios")),
                "per_round_ratios": confirmation.get("per_round_ratios", first.get("per_round_ratios")),
                "confirmation": confirmation_obj}
    reasons = confirmation.get("reasons")
    if reasons is None:
        if confirmation.get("error") is not None:
            reasons = [str(confirmation.get("error"))]
        elif confirmation.get("reason") is not None:
            reasons = [str(confirmation.get("reason"))]
        else:
            reasons = [f"confirmation {status} carries no measurement"]
    if not isinstance(reasons, list):
        reasons = [str(reasons)]
    confirmation_obj = {
        "status": status,
        "misses": conf_misses,
        "confirmed_metrics": [],
        "attempt": confirmation.get("attempt"),
        "different_metric_misses": [],
        "reasons": reasons,
        "ratios": confirmation.get("ratios"),
        "per_round_ratios": confirmation.get("per_round_ratios"),
    }
    return {**first, "status": "REGRESSED", "confirmation": confirmation_obj}


def _second_session_evidence(candidate, resolved):
    """Evidence object for the cross-session confirmation, or None parts."""
    confirmation = resolved.get("confirmation") if isinstance(resolved, dict) else None
    return {
        "status": resolved.get("status"),
        "candidate_status": candidate.get("status"),
        "candidate_attempt": candidate.get("attempt"),
        "candidate_ratios": candidate.get("ratios"),
        "candidate_per_round_ratios": candidate.get("per_round_ratios"),
        "misses": resolved.get("misses", []),
        "confirmed_metrics": (confirmation or {}).get("confirmed_metrics", []),
        "ratios": resolved.get("ratios"),
        "per_round_ratios": resolved.get("per_round_ratios"),
        "confirmation": confirmation,
    }


def _measure_second_session(lane, sampler, mode, directory, limits):
    """Measure a fresh candidate session and confirm it in-session if needed.

    Returns (resolved, evidence). The resolved verdict is the second
    session's own pooled verdict when its candidate regresses, PASSED
    when its candidate passes, and the candidate itself otherwise
    (INCONCLUSIVE/ERROR never clears a first-session regression).
    """
    previous_order = getattr(sampler, "pair_order", ORDER)
    sampler.pair_order = MIRRORED_ORDER
    try:
        candidate = bounded_measure(lane, True, sampler, directory / "second-session", mode, None)
        if needs_confirmation(candidate, False):
            confirmation = bounded_measure(
                lane, True, sampler, directory / "second-session-confirmation", mode, None)
            resolved = resolve_paired_confirmation(candidate, confirmation, limits)
        else:
            resolved = candidate
        return resolved, _second_session_evidence(candidate, resolved)
    finally:
        sampler.pair_order = previous_order


def confirm_paired_lane(lane, first, sampler, mode, lane_dir):
    """Confirm a regressed lane in-session, then across a second session.

    The in-session confirmation (one pooled verdict over candidate +
    confirmation rounds) cannot decorrelate session-level bias: both
    samples share the runner's current load, and this lane family has
    measured pervasive pooled regressions on an unchanged revision in
    one session while passing in others. A pooled REGRESSED therefore
    needs a second fresh measurement session to reproduce it per
    metric: only metrics whose pooled miss appears in both sessions
    stay confirmed, so a different metric regressing in the second
    session does not reproduce the first session's miss
    (second-session-only misses stay recorded in the evidence). A
    second session with no confirmed overlap clears the lane
    (first-session misses stay visible as unconfirmed), and an
    inconclusive or error second session never clears it; likewise a
    passing second sample never clears a first session whose own
    in-session confirmation was unavailable. Sessions
    run sequentially on the same runner, so this decorrelates
    temporal load rather than machine identity.
    """
    if not needs_confirmation(first, False):
        return first, None
    directory = Path(lane_dir) / CONFIRMATION_DIR_NAME
    limits = lane["policy"]["paired_regression"]
    confirmation = bounded_measure(lane, True, sampler, directory, mode, None)
    final = resolve_paired_confirmation(first, confirmation, limits)
    second_session = None
    if final.get("status") == "REGRESSED":
        resolved, second_session = _measure_second_session(lane, sampler, mode, directory, limits)
        final = dict(final)
        confirmation_obj = dict(final.get("confirmation") or {})
        confirmation_obj["second_session"] = second_session
        first_confirmed = list(confirmation_obj.get("confirmed_metrics", []))
        second_confirmed = list(second_session.get("confirmed_metrics", []))
        reproduced = [metric for metric in first_confirmed if metric in second_confirmed]
        confirmation_obj["second_session_only_metrics"] = [
            metric for metric in second_confirmed if metric not in first_confirmed]
        # A measured disjoint regression (both sessions confirmed
        # non-empty, disjoint metrics) clears like a passing second
        # session. An empty confirmed list on either side means that
        # session's in-session confirmation was unavailable, which is
        # absence of evidence and never clears: a passing second
        # sample does not clear a first session whose own confirmation
        # errored, because that session was never validly resolved.
        measured_disjoint = (
            resolved.get("status") == "REGRESSED"
            and bool(first_confirmed) and bool(second_confirmed) and not reproduced)
        if (resolved.get("status") == "PASSED" and first_confirmed) or measured_disjoint:
            final["status"] = "PASSED"
            final["unconfirmed_misses"] = list(final.get("misses", []))
            final["misses"] = []
            confirmation_obj["confirmed_metrics"] = []
        elif resolved.get("status") == "REGRESSED" and reproduced:
            reproduced_set = set(reproduced)
            kept = [m for m in final.get("misses", []) if m.split()[0] in reproduced_set]
            dropped = [m for m in final.get("misses", []) if m.split()[0] not in reproduced_set]
            final["misses"] = kept
            final["unconfirmed_misses"] = dropped + list(final.get("unconfirmed_misses", []))
            confirmation_obj["confirmed_metrics"] = reproduced
        final["confirmation"] = confirmation_obj
    write_json(directory / "confirmation.json", {
        "lane": lane["name"],
        "first_attempt": first.get("attempt"),
        "confirmation_attempt": confirmation.get("attempt"),
        "confirmation_status": confirmation.get("status"),
        "final_status": final.get("status"),
        "confirmed_metrics": final.get("confirmation", {}).get("confirmed_metrics", []),
        "confirmation": final.get("confirmation"),
        "second_session_status": (second_session or {}).get("status"),
        "unconfirmed_misses": final.get("unconfirmed_misses", []),
    })
    return final, confirmation


def aggregate(samples, lane):
    # Every single sample is functionally validated before aggregation. No
    # failed/crashed/wrong-response sample can be discarded as an outlier.
    for record in samples:
        validate(record, lane)
    consistent(samples, lane, False, same_role=True)
    record = dict(samples[0])
    spread = dict(record["sample_spread"])
    for field in ("requests_per_sec", "requests_per_cpu_second", "requests_per_total_cpu_second",
                  "latency_p99_ms", "mean_time_per_request_ms", "latency_max_ms"):
        if field not in record:
            continue
        values = sorted(number(s, field) for s in samples)
        record[field] = values[len(values) // 2]
        spread_field = {"latency_p99_ms": "latency_p99_ratio", "mean_time_per_request_ms": "mean_time_per_request_ms_ratio"}.get(field, field + "_ratio")
        spread[spread_field] = values[-1] / values[0]
    record.update(sample_attempts=len(samples), valid_samples=len(samples), sample_spread=spread)
    return record


def cache_writeback_log_status(log_path):
    """Detect failed cache writes and response body length errors in one log."""
    try:
        if not log_path.is_file():
            raise ValueError("required qpxd-cache log is missing")
        failure_count = 0
        response_body_length_failure_count = 0
        body_length_errors = (
            "response body ended before declared content-length was satisfied",
            "response body exceeded declared content-length",
        )
        with log_path.open(encoding="utf-8") as log:
            for line_number, line in enumerate(log, 1):
                if not line.strip():
                    continue
                try:
                    event = json.loads(line)
                except json.JSONDecodeError as error:
                    raise ValueError(f"malformed qpxd-cache JSON log at line {line_number}") from error
                if not isinstance(event, dict):
                    raise ValueError(f"qpxd-cache log entry at line {line_number} is not an object")
                message = event.get("message")
                if isinstance(message, str) and message.startswith("cache writeback failed"):
                    failure_count += 1
                error_text = event.get("error")
                if any(
                    isinstance(value, str) and any(error in value for error in body_length_errors)
                    for value in (message, error_text)
                ):
                    response_body_length_failure_count += 1
    except (OSError, ValueError) as error:
        return {
            "status": "unestablished",
            "failure_count": None,
            "response_body_length_failure_count": None,
            "detail": str(error),
        }
    if failure_count:
        status = "writeback_failure_observed"
    elif response_body_length_failure_count:
        status = "response_body_length_failure_observed"
    else:
        status = "no_cache_miss_response_failure_logged"
    return {
        "status": status,
        "failure_count": failure_count,
        "response_body_length_failure_count": response_body_length_failure_count,
        "detail": None,
    }


class Sampler:
    def __init__(self, previous_bin, previous_sha):
        self.binaries = {"current": Path(os.environ.get("QPXD_BIN", ROOT / "target/release/qpxd")).resolve(),
                         "previous": Path(previous_bin).resolve()}
        self.identities = {}
        self.sample_env = {}
        self.pair_order = ORDER
        toolchain = subprocess.check_output(["rustc", "-Vv"], text=True).strip()
        runner = os.environ.get("GITHUB_RUN_ID", "local") + ":" + os.environ.get("GITHUB_JOB", "local") + ":" + os.environ.get("RUNNER_NAME", "local")
        for role, path in self.binaries.items():
            if not path.is_file() or not os.access(path, os.X_OK):
                fail(f"missing executable {role} qpxd binary")
            self.identities[role] = {"source_sha": previous_sha if role == "previous" else subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip(),
                                     "binary_sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
                                     "toolchain": toolchain, "runner": runner}

    def _validate_cache_writeback_admission_metric(self, directory, records, *, competitive_proxy=None):
        """Require admission evidence from the current cache-miss candidate."""
        if competitive_proxy is not None:
            records = [record for record in records if record["proxy"] == competitive_proxy]
        validation = {"status": "unestablished", "rejections": None}
        if len(records) != 1:
            validation["detail"] = (
                "paired cache-miss sampler did not return exactly one record" if competitive_proxy is None
                else "competitive cache-miss sampler did not return exactly one candidate record"
            )
        else:
            value = records[0].get("cache_writeback_admission_rejections")
            if type(value) is not int or value < 0:
                validation["detail"] = "cache writeback admission rejection metric is missing or malformed"
            elif value != 0:
                validation.update(status="rejections_observed", rejections=value)
                validation["detail"] = "cache writeback admission rejection metric is nonzero"
            else:
                validation.update(status="zero_rejections_observed", rejections=0, detail=None)
        write_json(directory / "cache-writeback-admission-validation.json", validation)
        if validation["status"] == "rejections_observed":
            raise InconclusiveCandidate(
                "candidate cache-miss measurement is inconclusive: "
                f"{validation['rejections']} cache writeback admission rejection(s); "
                "see cache-writeback-admission-validation.json"
            )
        if validation["status"] != "zero_rejections_observed":
            message = (
                "cache writeback admission validity unestablished "
                f"({validation['detail']}); see cache-writeback-admission-validation.json"
            )
            if competitive_proxy is not None:
                raise InconclusiveCandidate(message)
            fail(message)

    def _validate_cache_writeback_log(self, directory, role):
        log_relative_path = Path("logs/qpxd-cache.log")
        validation = cache_writeback_log_status(directory / log_relative_path)
        validation.update({
            "log": str(log_relative_path),
            "scope": "full qpxd-cache log for this sampler invocation, including setup and verification",
            "limitation": "absence of logged errors does not prove every asynchronous write completed or no unlogged body-length mismatch occurred; candidate admission rejections are validated separately, while the pinned reference does not export that counter",
        })
        write_json(directory / "cache-writeback-validation.json", validation)
        if validation["status"] == "no_cache_miss_response_failure_logged":
            return
        if validation["status"] == "writeback_failure_observed":
            reason = f"cache writeback failure observed ({validation['failure_count']} event(s))"
        elif validation["status"] == "response_body_length_failure_observed":
            reason = (
                "cache-miss response body length failure observed "
                f"({validation['response_body_length_failure_count']} event(s))"
            )
        else:
            reason = f"cache writeback validity unestablished ({validation['detail']})"
        reason += "; see logs/qpxd-cache.log and cache-writeback-validation.json"
        if role == "previous":
            raise InconclusiveReference(f"pinned reference {reason}")
        fail(reason)

    def sample(self, lane, role, paired, directory):
        directory.mkdir(parents=True, exist_ok=False)
        env = os.environ.copy()
        env.update(self.sample_env)
        env["QPXD_BIN"] = str(self.binaries[role])
        prefix = "QPX_HTTP2_COMPARE_" if lane["kind"] == "http2" else "QPX_PROXY_COMPARE_"
        cache_miss = lane.get("bench") == "proxy_cache_miss_http1" and lane.get("qpx") == "qpxd-cache"
        check_admission = cache_miss and role == "current"
        env.update({prefix + "BODY_SIZES": str(lane["body_bytes"]),
                    prefix + "SAMPLE_ATTEMPTS": "1" if paired else "3",
                    prefix + "MIN_VALID_SAMPLES": "1" if paired else "3",
                    prefix + "PROXY_FILTER": lane["qpx"] if paired else ",".join([lane["qpx"], *lane["references"]]),
                    prefix + "LOG_DIR": str(directory / "logs")})
        if lane["kind"] == "http2":
            if not paired:
                env[prefix + "PROXY_FILTER"] = "direct-backend,qpxd,nginx"
            env[prefix + "MAX_CONCURRENT_STREAMS_VALUES"] = str(lane["max_concurrent_streams"])
        else:
            env[prefix + "BENCH_FILTER"] = lane["bench"]
            env[prefix + "MISS_SAMPLE_ATTEMPTS"] = "1" if paired else "3"
            if check_admission:
                env[prefix + "CACHE_ADMISSION_METRICS_PORT"] = "19093"
        out = directory / "samples.jsonl"
        script = ROOT / "scripts" / ("perf-audit-http2-compare.sh" if lane["kind"] == "http2" else "perf-audit-proxy-compare.sh")
        if self.sample_env:
            write_json(directory / "request.json", {
                "diagnostic_only": True, "identity": self.identities[role],
                "command": [str(script), str(out)],
                "parameters": {k: v for k, v in env.items() if k.startswith(prefix)},
            })
        command_log = directory / "command.log"
        with command_log.open("w") as log:
            process = subprocess.run([str(script), str(out)], env=env, stdout=log, stderr=subprocess.STDOUT)
        if cache_miss:
            # Validate the collected log after the sampler has shut down so
            # late background-write failures are not hidden by MISS headers or
            # the single post-sample sentinel.
            self._validate_cache_writeback_log(directory, role)
        if process.returncode == 75 and not paired and role == "current":
            raise RetryableInvalid(f"reference sample invalid; see {directory.name}/command.log (sampler exit 75)")
        if process.returncode and role == "previous":
            message = f"sampler exited {process.returncode}; see {directory.name}/command.log (not retryable)"
            raise InconclusiveReference(f"pinned reference measurement unavailable: {message}")
        if process.returncode and not paired and role == "current":
            if check_admission:
                # A failed startup check or scrape stops the sampler before it emits a record.
                with command_log.open(errors="replace") as log:
                    for line in log:
                        if line.startswith((
                            "cache writeback admission rejection metric is missing or malformed",
                            "cache writeback admission rejection metric is nonzero:",
                            "qpxd-cache metrics endpoint unavailable during ",
                        )):
                            raise InconclusiveCandidate(
                                f"candidate cache-miss measurement is inconclusive: {line.strip()}; "
                                f"see {directory.name}/command.log"
                            )
            try:
                records = load_jsonl(out, validate_records=False)
                result = evaluate(records, lane, mode="shared")
            except (ValueError, KeyError, TypeError, OSError):
                fail(
                    f"sampler exited {process.returncode}; candidate measurement invalid or unavailable; "
                    f"see {directory.name}/command.log"
                )
            if check_admission:
                self._validate_cache_writeback_admission_metric(directory, records, competitive_proxy=lane["qpx"])
            if result["status"] == "INCONCLUSIVE":
                reasons = result.get("reasons", [])
                if any(reason.startswith(lane["qpx"] + " ") for reason in reasons):
                    return records  # Preserve a candidate-spread diagnosis for evaluate().
                details = "; ".join(reasons) or "comparison has no valid reference lane"
                raise InconclusiveReference(
                    f"competitive sampler exited {process.returncode}: {details}; "
                    f"see {directory.name}/command.log and samples.jsonl"
                )
            fail(f"sampler exited {process.returncode}; see {directory.name}/command.log (not retryable)")
        if process.returncode:
            fail(f"sampler exited {process.returncode}; see {directory.name}/command.log (not retryable)")
        try:
            records = load_jsonl(out, validate_records=False)
            for record in records:
                if not matches(record, lane):
                    fail(f"sampler returned an unexpected workload for {lane['name']}")
        except (ValueError, KeyError, TypeError, OSError) as error:
            if role == "previous":
                raise InconclusiveReference(f"pinned reference measurement invalid: {error}") from error
            raise
        if check_admission:
            competitive_proxy = None if paired else lane["qpx"]
            self._validate_cache_writeback_admission_metric(
                directory, records, competitive_proxy=competitive_proxy
            )
        return records

    def __call__(self, lane, paired, directory):
        if not paired:
            return self.sample(lane, "current", False, directory / "competitive")
        samples = {role: [] for role in self.binaries}
        for index, roles in enumerate(self.pair_order, 1):
            for role in roles:
                records = self.sample(lane, role, True, directory / f"round-{index}-{role}")
                if len(records) != 1 or records[0]["proxy"] != lane["qpx"]:
                    fail("paired sampler did not return exactly one qpx lane")
                samples[role].append(records[0])
        aggregated = {}
        for role in ("current", "previous"):
            try:
                aggregated[role] = aggregate(samples[role], lane)
            except (ValueError, KeyError, TypeError, OSError) as error:
                if role == "previous":
                    raise InconclusiveReference(f"pinned reference measurement invalid: {error}") from error
                raise
        cpu = "requests_per_total_cpu_second" if lane["kind"] == "http2" else "requests_per_cpu_second"
        deltas = [{"throughput_ratio": number(c, "requests_per_sec") / number(p, "requests_per_sec"),
                   "cpu_efficiency_ratio": number(c, cpu) / number(p, cpu),
                   "p99_latency_ratio": number(c, "latency_p99_ms") / number(p, "latency_p99_ms")}
                  for c, p in zip(samples["current"], samples["previous"])]
        return [{**aggregated[role], **self.identities[role], "pair_role": role, "pair_order": self.pair_order, "sample_spread_basis": "full_range", "paired_metric_ratios": deltas} for role in ("current", "previous")]


def run(args, diagnostic=False):
    kinds = ("proxy", "origin") if args.suite == "proxy" else ("http2",)
    configs_lanes = [objectives(k) for k in kinds]
    if diagnostic:
        config, lanes = configs_lanes[0]
        lanes = [lane for lane in lanes if lane["body_bytes"] == 1048576
                 and lane["max_concurrent_streams"] in (1, 100)]
        if len(lanes) != 2:
            fail("HTTP/2 diagnostic requires exactly the 1 MiB m=1 and m=100 lanes")
        configs_lanes = [(config, lanes)]
    policies = [config["ci_policy"] for config, _ in configs_lanes]
    if any(policy != policies[0] for policy in policies):
        fail("suite policies disagree")
    policy = policies[0]
    if args.previous_sha != policy["previous_release"]["sha"]:
        fail("previous binary build SHA does not match the pinned release")
    mode = assessment()
    sampler = Sampler(args.previous_bin, args.previous_sha)
    baseline = load_baseline(ROOT / "perf/baseline-proxy-compare.json") if args.suite == "proxy" else None
    out = Path(args.out).resolve()
    out.mkdir(parents=True, exist_ok=False)
    metadata = {}
    if diagnostic:
        sampler.sample_env = HTTP2_DIAGNOSTIC_ENV.copy()
        metadata = {"diagnostic_only": True, "notice": DIAGNOSTIC_NOTICE,
                    "identities": sampler.identities, "parameters": sampler.sample_env,
                    "lanes": [lane["name"] for lane in configs_lanes[0][1]],
                    "pair_order": ORDER, "max_attempts": policy["max_attempts"],
                    "pair_samples": policy["pair_samples"], "assessment_mode": mode}
        write_json(out / "diagnostic.json", metadata)
    results = []
    accepted = {"paired": []} if diagnostic else {"paired": [], "competitive": []}
    pending = []
    for _, lanes in configs_lanes:
        for lane in lanes:
            for paired in ((True,) if diagnostic else (True, False)):
                name = "paired" if paired else "competitive"
                result = bounded_measure(lane, paired, sampler, out / lane["name"] / name, mode,
                                         baseline if lane["kind"] == "proxy" and not paired else None)
                results.append(result)
                if result["status"] in ("PASSED", "REGRESSED", "REPORT_ONLY", "OBJECTIVE_MISS"):
                    attempt_file = out / lane["name"] / name / f'attempt-{result["attempt"]}' / "measurements.jsonl"
                    accepted[name] += load_jsonl(attempt_file)
                    if name == "paired" and needs_confirmation(result, diagnostic):
                        pending.append((len(results) - 1, lane))
                write_json(out / "summary.json", {**summary(results), **metadata})
    for index, lane in pending:
        first = results[index]
        lane_dir = out / lane["name"]
        final, confirmation = confirm_paired_lane(lane, first, sampler, mode, lane_dir)
        results[index] = final
        if final["status"] == "PASSED" and confirmation is not None:
            first_file = lane_dir / "paired" / f'attempt-{first["attempt"]}' / "measurements.jsonl"
            conf_attempt = confirmation.get("attempt")
            conf_file = lane_dir / CONFIRMATION_DIR_NAME / f"attempt-{conf_attempt}" / "measurements.jsonl"
            if conf_attempt is not None and conf_file.is_file() and first_file.is_file():
                first_records = load_jsonl(first_file)
                conf_records = load_jsonl(conf_file)
                accepted["paired"] = [record for record in accepted["paired"]
                                      if record not in first_records] + conf_records
        write_json(out / "summary.json", {**summary(results), **metadata})
    if args.suite == "http2" and not diagnostic:
        results.append(http2_aggregate(configs_lanes[0][0], results))
    for name, records in accepted.items():
        write_jsonl(out / f"accepted-{name}.jsonl", records)
    report = {**summary(results), **metadata}
    write_json(out / "summary.json", report)
    print(json.dumps(report, indent=2))
    step_summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if step_summary:
        with open(step_summary, "a") as handle:
            label = "HTTP/2 diagnostic (diagnostic_only)" if diagnostic else f"{args.suite} performance"
            handle.write(f"## {label}: {report['status']}\n\n````json\n{json.dumps(report, indent=2)}\n````\n")
            if diagnostic:
                handle.write("\nPaired measurements (all attempts, invalid samples and command logs are in the diagnostic artifact):\n\n````json\n")
                handle.write(json.dumps(accepted["paired"], indent=2) + "\n````\n")
    return exit_code(results)


def check(args):
    config, lanes = objectives(args.kind, args.objectives)
    records = load_jsonl(args.jsonl, validate_records=False)
    baseline = load_baseline(args.baseline) if args.baseline else None
    results = []
    for lane in lanes:
        try:
            results.append(evaluate(records, lane, args.paired, baseline=baseline))
        except (ValueError, KeyError, TypeError) as error:
            results.append({"lane": lane["name"], "assessment": "paired" if args.paired else "competitive", "status": "ERROR", "error": str(error)})
    if args.kind == "http2" and not args.paired:
        results.append(http2_aggregate(config, results))
    print(json.dumps(summary(results), indent=2))
    return exit_code(results)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    checker = sub.add_parser("check")
    checker.add_argument("kind", choices=("proxy", "origin", "http2"))
    checker.add_argument("jsonl")
    checker.add_argument("--objectives")
    checker.add_argument("--baseline")
    checker.add_argument("--paired", action="store_true")
    runner = sub.add_parser("run")
    runner.add_argument("suite", choices=("proxy", "http2"))
    runner.add_argument("out")
    runner.add_argument("--previous-bin", required=True)
    runner.add_argument("--previous-sha", required=True)
    diagnostic = sub.add_parser("diagnostic-http2", help="fixed paired-only 1 MiB HTTP/2 diagnostic; not an acceptance gate")
    diagnostic.set_defaults(suite="http2")
    diagnostic.add_argument("out")
    diagnostic.add_argument("--previous-bin", required=True)
    diagnostic.add_argument("--previous-sha", required=True)
    generate = sub.add_parser("generate")
    generate.add_argument("jsonl")
    generate.add_argument("baseline")
    generate.add_argument("--threshold", type=float, default=.05)
    args = parser.parse_args()
    try:
        if args.command == "diagnostic-http2":
            return run(args, diagnostic=True)
        if args.command == "run":
            return run(args)
        if args.command == "check":
            return check(args)
        if not math_is_threshold(args.threshold):
            fail("threshold must be finite and in [0, 1)")
        write_json(args.baseline, {"schema_version": 4, "metric": "multi_axis_proxy_dominance",
                                  "resource_measurement": "sampled_workload_peak_v1", "shared_assessment": "report_only",
                                  "degradation_threshold": args.threshold, "baselines": collect_ratios(load_jsonl(args.jsonl))})
        return 0
    except (ValueError, KeyError, TypeError, OSError, subprocess.SubprocessError) as error:
        print(json.dumps({"status": "ERROR", "error": str(error)}), file=sys.stderr)
        return 1


def math_is_threshold(value):
    return 0 <= value < 1  # NaN and infinities are rejected by these comparisons.


if __name__ == "__main__":
    sys.exit(main())
