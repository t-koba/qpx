#!/usr/bin/env python3
"""Small JSONL fixture demo; no benchmarks or network. Artifacts are retained."""
import copy
import ctypes
import ctypes.util
import importlib.util
import json
import re
import shlex
import shutil
import subprocess
import sys
import unittest
from unittest.mock import patch
from types import SimpleNamespace
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts/lib"))
from perf_policy import (bounded_measure, effective_limits, effective_limits_digest,
                         evaluate, exit_code, load_jsonl, objectives,
                         streaming_profile_digest, summary, write_json, write_jsonl)

ARTIFACTS = ROOT / "target/perf/policy-fixtures"
ORDER = [["current", "previous"], ["previous", "current"], ["current", "previous"]]
SPEC = importlib.util.spec_from_file_location("driver", ROOT / "scripts/perf-audit-policy.py")
DRIVER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(DRIVER)


def shell_function(script, name):
    """Run the real shell functions without starting servers or requiring tools."""
    source = (ROOT / "scripts" / script).read_text()
    return re.search(r"(?ms)^" + re.escape(name) + r"\(\) \{.*?^\}$", source).group()


def fixture_sampler(lane):
    sampler = object.__new__(DRIVER.Sampler)
    sampler.binaries = {"current": ROOT / "target/fixture-current", "previous": ROOT / "target/fixture-previous"}
    sampler.sample_env = {}
    sampler.pair_order = ORDER
    sampler.identities = {r: {"source_sha": "a" * 40 if r == "current" else lane["policy"]["previous_release"]["sha"],
                               "binary_sha256": str(i + 1) * 64, "toolchain": "fixture", "runner": "fixture"}
                          for i, r in enumerate(sampler.binaries)}
    return sampler


def record(lane, proxy):
    result = dict(bench=lane["bench"], body_bytes=lane["body_bytes"], proxy=proxy,
                  valid=True, sample_attempts=3, valid_samples=3,
                  aggregation="conservative_median_per_metric", sampling_order="round_robin_interleaved",
                  sample_spread_basis="tightest_valid_majority", benchmark_schema_version=4,
                  resource_measurement="sampled_workload_peak_v1", kernel_resource_metrics=True,
                  execution_model="async-io", role_workers=lane.get("qpx_role_workers", 1),
                  blocking_workers=lane.get("qpx_blocking_workers"), backend_workers=3,
                  health_check_interval_ms=5000, logical_cpus=4,
                  duration_seconds=10, target_duration_seconds=10, threads=2, concurrency=64,
                  client_threads=2, server_workers=4, requests=100, complete_requests=100,
                  started_requests=100, succeeded_requests=100, benchmark_request_count=100,
                  calibration_requests=100, calibration_duration_ms=2000,
                  requests_per_sec=100, requests_per_cpu_second=100, requests_per_total_cpu_second=50,
                  mean_time_per_request_ms=1, latency_p99_ms=1, latency_max_ms=2,
                  cpu_ms=1000, backend_cpu_ms=1000, total_cpu_ms=2000,
                  rss_baseline_kb=100, rss_peak_kb=120, rss_growth_kb=20,
                  backend_rss_baseline_kb=100, backend_rss_peak_kb=120, backend_rss_growth_kb=20,
                  total_rss_peak_kb=240, total_rss_growth_kb=40,
                  fd_baseline=10, fd_peak=12, fd_growth=2,
                  backend_fd_baseline=10, backend_fd_peak=12, backend_fd_growth=2,
                  total_fd_peak=24, total_fd_growth=4,
                  scheduler_queue_delay_us_per_request=1,
                  connect_errors=0, read_errors=0, write_errors=0, timeout_errors=0,
                  failed_requests=0, non_2xx_responses=0, bad_length_responses=0, cache_result_errors=0,
                  cache_writeback_verified=True, max_read_error_rate_ppm=1000,
                  status_before="200", status_after="200",
                  workload_profile=lane.get("workload_profile", "minimal_proxy_v1"),
                  sample_spread={f: 1.0 for f in ("requests_per_sec_ratio", "requests_per_cpu_second_ratio", "requests_per_total_cpu_second_ratio", "latency_p99_ratio", "mean_time_per_request_ms_ratio")})
    if lane["kind"] == "http2":
        result.update(benchmark_schema_version=7, max_concurrent_streams=lane["max_concurrent_streams"])
        if proxy == "direct-backend":
            result.update(total_rss_peak_kb=120, total_rss_growth_kb=20, total_fd_peak=12, total_fd_growth=2)
    if proxy in ("apache", "apache-webdav"):
        result["execution_model"] = "thread-per-request"
    if proxy in lane["references"]:
        result["role_workers"] = lane.get("reference_role_workers", result["role_workers"])
    return result


def pair(lane, throughput=1.0, cpu=1.0, p99=1.0, spread=1.0, invalid_role="current"):
    current, previous = [record(lane, lane["qpx"]) for _ in range(2)]
    current["requests_per_sec"] *= throughput
    current["requests_per_cpu_second"] *= cpu
    current["requests_per_total_cpu_second"] *= cpu
    current["latency_p99_ms"] *= p99
    deltas = [{"throughput_ratio": throughput, "cpu_efficiency_ratio": cpu, "p99_latency_ratio": p99}] * 3
    for index, (role, r) in enumerate(zip(("current", "previous"), (current, previous))):
        r.update(pair_role=role, pair_order=ORDER, sample_spread_basis="full_range", paired_metric_ratios=deltas,
                 source_sha="a" * 40 if role == "current" else lane["policy"]["previous_release"]["sha"],
                 binary_sha256=str(index + 1) * 64, toolchain="fixture-rustc", runner="fixture-runner")
        if role == invalid_role:
            r["sample_spread"]["requests_per_sec_ratio"] = spread
    return [current, previous]


class PolicyTests(unittest.TestCase):
    def test_streaming_profile_digest_tracks_graded_values(self):
        profile = ROOT / "perf/streaming-performance-objectives.json"
        baseline = streaming_profile_digest(profile)
        cases = (("fast", "max_gap_ratio", 1000.0),
                 ("slow", "max_total_fd_peak_ratio", 5.0),
                 ("stability", "max_reference_total_sample_spread_ratio", 10.0),
                 ("paired", "max_total_time_ratio", 2.0))
        for section, key, weakened in cases:
            with self.subTest(section=section, key=key):
                data = json.loads(profile.read_text())
                self.assertIn(key, data[section])
                data[section][key] = weakened
                candidate = self.directory / ("streaming-" + section + ".json")
                candidate.write_text(json.dumps(data))
                self.assertNotEqual(baseline, streaming_profile_digest(candidate))
        gate = (ROOT / "scripts/check-ci-acceptance-gates.sh").read_text()
        match = re.search(
            r"require_streaming_profile_digest\s+perf/streaming-performance-objectives\.json\s+([0-9a-f]{64})",
            gate)
        self.assertIsNotNone(match, "streaming profile digest pin is missing from the gate")
        self.assertEqual(baseline, match.group(1))

    def test_effective_limits_digest_tracks_lane_overrides(self):
        base = {"defaults": {"min_throughput_ratio": 1.25, "max_p99_latency_ratio": 0.8},
                "lanes": [{"min_throughput_ratio": 1.15}, {}]}
        baseline = effective_limits_digest(base)
        self.assertEqual(effective_limits(base)[0]["min_throughput_ratio"], 1.15)
        self.assertEqual(effective_limits(base)[0]["max_p99_latency_ratio"], 0.8)
        weakened = copy.deepcopy(base)
        weakened["lanes"][0]["min_throughput_ratio"] = 1.0
        self.assertNotEqual(baseline, effective_limits_digest(weakened))
        relaxed = copy.deepcopy(base)
        relaxed["defaults"]["max_p99_latency_ratio"] = 0.95
        self.assertNotEqual(baseline, effective_limits_digest(relaxed))

    def setUp(self):
        self.directory = ARTIFACTS / self._testMethodName
        self.directory.mkdir(parents=True)
        self.lanes = [lane for kind in ("proxy", "origin", "http2") for lane in objectives(kind)[1]]
        self.pair_lanes = [lane for lane in self.lanes if lane.get("pair_compatibility", {}).get("applicable", True)]

    def measure(self, lane, attempts, name="lane", paired=True):
        calls = []
        def fixture_measure(_lane, _paired, directory):
            calls.append(directory)
            payload = attempts[len(calls) - 1]
            source = directory / "fixture.jsonl"
            if isinstance(payload, str):
                source.write_text(payload)
            else:
                write_jsonl(source, payload)
            return load_jsonl(source, validate_records=False)
        result = bounded_measure(lane, paired, fixture_measure, self.directory / name, mode="shared")
        write_json(self.directory / (name + "-summary.json"), summary([result]))
        self.assertEqual(len(calls), result.get("attempt", 0))
        for directory in calls:
            self.assertTrue((directory / "result.json").is_file())
            self.assertTrue((directory / "fixture.jsonl").is_file())
        return result, len(calls)

    def test_comparison_toolchain_is_pinned_and_shared(self):
        policies = [objectives(kind)[0]["ci_policy"] for kind in ("proxy", "origin", "http2")]
        self.assertEqual(len({policy["comparison_rust_toolchain"] for policy in policies}), 1)
        self.assertRegex(policies[0]["comparison_rust_toolchain"], r"^[0-9]+\.[0-9]+\.[0-9]+$")
        config = json.loads((ROOT / "perf/proxy-performance-objectives.json").read_text())
        config["ci_policy"]["comparison_rust_toolchain"] = "stable"
        path = self.directory / "invalid-comparison-toolchain.json"
        write_json(path, config)
        with self.assertRaises(ValueError):
            objectives("proxy", path)

    def test_comparison_binary_builds_use_shared_policy_toolchain(self):
        workflow = (ROOT / ".github/workflows/ci.yml").read_text()
        for job in ("perf_previous_release_binary", "perf_current_qpxd_binary"):
            match = re.search(
                rf"(?ms)^  {re.escape(job)}:\n(.*?)(?=^  [A-Za-z0-9_-]+:\n|\Z)", workflow)
            self.assertIsNotNone(match, job)
            block = match.group(1)
            self.assertIn("id: comparison_rust_toolchain", block)
            self.assertIn("perf/proxy-performance-objectives.json", block)
            self.assertIn("toolchain: ${{ steps.comparison_rust_toolchain.outputs.version }}", block)
            self.assertIn('RUSTUP_TOOLCHAIN=%s\\n', block)

    def test_previous_release_binary_cache_is_exact_and_trusted(self):
        workflow = (ROOT / ".github/workflows/ci.yml").read_text()
        match = re.search(
            r"(?ms)^  perf_previous_release_binary:\n(.*?)(?=^  [A-Za-z0-9_-]+:\n|\Z)", workflow)
        self.assertIsNotNone(match)
        block = match.group(1)
        for required in (
            "uses: actions/cache/restore@v4",
            "uses: actions/cache/save@v4",
            "cargo_lock_sha256=%s",
            "runner_paths_sha256=%s",
            "workflow_sha256=%s",
            "rustc_vv_sha256=%s",
            "target=%s",
            "cargo_config_sha256=%s",
            "runner_environment_sha256=%s",
            "build_environment_sha256=%s",
            "recipe=cargo build -p qpxd --release --locked --features http3-backend-qpx",
            "test \"$(git -C .perf-previous-release rev-parse HEAD)\" = \"$pin\"",
            "cmp \"$RUNNER_TEMP/qpx-perf-previous-release-build-inputs.txt\" \"$dir/build-inputs.txt\"",
            "test \"$actual_sha\" = \"$expected_sha\"",
            "github.event_name != 'pull_request'",
            "github.ref == 'refs/heads/alpha'",
            "github.ref == 'refs/heads/main'",
            "github.ref == 'refs/heads/mizu'",
        ):
            self.assertIn(required, block)
        self.assertNotIn("restore-keys:", block)
        self.assertIn("if: steps.previous_release_cache.outputs.cache-hit != 'true'", block)
        self.assertEqual(
            block.count("cargo build -p qpxd --release --locked --features http3-backend-qpx"), 2)

    def test_candidate_inconclusive_is_not_retried_or_failed(self):
        lane = next(lane for lane in self.pair_lanes if lane["bench"] == "proxy_cache_miss_http1")
        calls = []

        def measure(_lane, _paired, _directory):
            calls.append(True)
            raise DRIVER.InconclusiveCandidate("cache writeback admissions were rejected")

        result = bounded_measure(lane, True, measure, self.directory / "inconclusive-candidate", mode="shared")
        self.assertEqual(result["status"], "INCONCLUSIVE")
        self.assertEqual(result["reasons"], ["cache writeback admissions were rejected"])
        self.assertTrue(result["unmeasured"])
        self.assertEqual(len(calls), 1)
        self.assertEqual(exit_code([result]), 0)

    def test_run_refuses_existing_output_root_without_modifying_it(self):
        config, _ = objectives("proxy")
        output = self.directory / "existing-policy-output"
        output.mkdir()
        sentinel = output / "stale-measurement.jsonl"
        sentinel.write_text("stale measurement must remain untouched\n")
        args = SimpleNamespace(
            suite="proxy",
            out=str(output),
            previous_bin="unused-fixture-binary",
            previous_sha=config["ci_policy"]["previous_release"]["sha"],
        )
        with patch.object(DRIVER, "Sampler") as sampler:
            with self.assertRaises(FileExistsError):
                DRIVER.run(args)
        sampler.assert_called_once_with(args.previous_bin, args.previous_sha)
        self.assertEqual(sentinel.read_text(), "stale measurement must remain untouched\n")
        self.assertEqual(list(output.iterdir()), [sentinel])

    def http2_driver_fixture(self, diagnostic, invalid_previous=False):
        config, lanes = objectives("http2")
        sampler = fixture_sampler(lanes[0])
        calls = []
        output = self.directory / "output"
        step_summary = self.directory / "step-summary.md"
        args = SimpleNamespace(suite="http2", out=str(output), previous_bin="fixture",
                               previous_sha=config["ci_policy"]["previous_release"]["sha"])

        def sample(command, env, stdout, **_kwargs):
            prefix = "QPX_HTTP2_COMPARE_"
            lane = next(lane for lane in lanes
                        if str(lane["body_bytes"]) == env[prefix + "BODY_SIZES"]
                        and str(lane["max_concurrent_streams"]) == env[prefix + "MAX_CONCURRENT_STREAMS_VALUES"])
            role = "previous" if env["QPXD_BIN"].endswith("fixture-previous") else "current"
            calls.append((lane["name"], role, env.copy()))
            log_dir = Path(env[prefix + "LOG_DIR"])
            log_dir.mkdir()
            (log_dir / "raw-attempt.h2load").write_text("fixture raw output")
            stdout.write("fixture command output\n")
            if invalid_previous and role == "previous":
                return SimpleNamespace(returncode=1)
            records = [record(lane, proxy) for proxy in env[prefix + "PROXY_FILTER"].split(",")]
            multiplex = lane["max_concurrent_streams"] > 1
            for r in records:
                r.update(concurrency=int(env.get(prefix + ("MULTIPLEX_CONCURRENCY" if multiplex else "CONCURRENCY"), "1" if multiplex else "64")),
                         client_threads=int(env.get(prefix + ("MULTIPLEX_CLIENT_THREADS" if multiplex else "CLIENT_THREADS"), "1" if multiplex else "4")),
                         sample_attempts=int(env[prefix + "SAMPLE_ATTEMPTS"]),
                         valid_samples=int(env[prefix + "MIN_VALID_SAMPLES"]))
                if diagnostic and role == "current" and not multiplex:
                    r["latency_p99_ms"] *= 2  # A diagnostic must preserve REGRESSED.
            write_jsonl(command[-1], records)
            return SimpleNamespace(returncode=0)

        with patch.object(DRIVER, "Sampler", return_value=sampler), \
                patch.object(DRIVER.subprocess, "run", side_effect=sample), \
                patch.dict(DRIVER.os.environ, {"GITHUB_STEP_SUMMARY": str(step_summary)}), \
                patch("builtins.print"):
            code = DRIVER.run(args, diagnostic=diagnostic)
        return code, output, calls, step_summary.read_text(), sampler

    def test_http2_diagnostic_exact_paired_lanes_fixed_settings_and_artifacts(self):
        self.assertEqual(DRIVER.HTTP2_DIAGNOSTIC_ENV, {
            "QPX_HTTP2_COMPARE_CONCURRENCY": "64",
            "QPX_HTTP2_COMPARE_CLIENT_THREADS": "4",
            "QPX_HTTP2_COMPARE_MULTIPLEX_CONCURRENCY": "1",
            "QPX_HTTP2_COMPARE_MULTIPLEX_CLIENT_THREADS": "1",
            "QPX_HTTP2_COMPARE_TARGET_DURATION_SECONDS": "10",
        })
        # Inherited settings cannot change this diagnostic's fixed client modes.
        with patch.dict(DRIVER.os.environ, {key: "99" for key in DRIVER.HTTP2_DIAGNOSTIC_ENV}):
            code, output, calls, step_summary, sampler = self.http2_driver_fixture(True)
        self.assertEqual(code, 1)
        report = json.loads((output / "summary.json").read_text())
        self.assertTrue(report["diagnostic_only"])
        self.assertEqual(report["status"], "FAILED")
        self.assertEqual([r["status"] for r in report["results"]], ["REGRESSED", "PASSED"])
        self.assertEqual(report["identities"], sampler.identities)
        self.assertEqual(report["pair_order"], ORDER)
        self.assertEqual((report["pair_samples"], report["max_attempts"]), (3, 3))
        self.assertEqual(len(calls), 12)
        expected_lanes = [f"proxy_compare_http2_reverse/1048576/m={m}" for m in (1, 100)]
        self.assertEqual(report["lanes"], expected_lanes)
        for index, lane_name in enumerate(expected_lanes):
            self.assertEqual([(lane, role) for lane, role, _ in calls[index*6:(index+1)*6]],
                             [(lane_name, role) for roles in ORDER for role in roles])
        for lane_name, _, env in calls:
            for key, value in DRIVER.HTTP2_DIAGNOSTIC_ENV.items():
                self.assertEqual(env[key], value)
            if lane_name.endswith("/m=1"):
                self.assertEqual((env["QPX_HTTP2_COMPARE_CONCURRENCY"],
                                  env["QPX_HTTP2_COMPARE_CLIENT_THREADS"]), ("64", "4"))
            else:
                self.assertTrue(lane_name.endswith("/m=100"))
                self.assertEqual((env["QPX_HTTP2_COMPARE_MULTIPLEX_CONCURRENCY"],
                                  env["QPX_HTTP2_COMPARE_MULTIPLEX_CLIENT_THREADS"]), ("1", "1"))
            for key in ("SAMPLE_ATTEMPTS", "MIN_VALID_SAMPLES"):
                self.assertEqual(env["QPX_HTTP2_COMPARE_" + key], "1")
            self.assertEqual(env["QPX_HTTP2_COMPARE_PROXY_FILTER"], "qpxd")
        self.assertFalse((output / "accepted-competitive.jsonl").exists())
        self.assertEqual(len(list(output.rglob("request.json"))), 12)
        self.assertEqual(len(list(output.rglob("command.log"))), 12)
        self.assertEqual(len(list(output.rglob("raw-attempt.h2load"))), 12)
        request = json.loads(next(output.rglob("request.json")).read_text())
        self.assertTrue(request["diagnostic_only"])
        self.assertIn(request["identity"], sampler.identities.values())
        self.assertTrue(request["command"][0].endswith("perf-audit-http2-compare.sh"))
        self.assertIn("HTTP/2 diagnostic (diagnostic_only): FAILED", step_summary)
        self.assertIn("cannot establish causal stream-limit effects", step_summary)
        self.assertIn("does not satisfy or override CI acceptance gates", step_summary)
        for field in ("duration_seconds", "requests", "server_workers", "latency_p99_ms",
                      "requests_per_sec", "rss_peak_kb", "binary_sha256", "source_sha"):
            self.assertIn('"' + field + '"', step_summary)

    def test_http2_diagnostic_preserves_invalid_attempt_evidence(self):
        code, output, calls, step_summary, _ = self.http2_driver_fixture(True, invalid_previous=True)
        self.assertEqual(code, 0)  # Existing inconclusive policy, not a forced success status.
        report = json.loads((output / "summary.json").read_text())
        self.assertEqual(report["status"], "INCONCLUSIVE")
        self.assertTrue(all(r["status"] == "INCONCLUSIVE" for r in report["results"]))
        self.assertEqual(len(calls), 4)
        self.assertEqual(len(list(output.rglob("raw-attempt.h2load"))), 4)
        self.assertEqual(len(list(output.rglob("request.json"))), 4)
        self.assertEqual(len(list(output.rglob("result.json"))), 2)
        self.assertIn("INCONCLUSIVE", step_summary)

    def test_default_run_http2_keeps_full_matrix_competitive_and_aggregate(self):
        code, output, calls, step_summary, sampler = self.http2_driver_fixture(False)
        self.assertEqual(code, 0)
        report = json.loads((output / "summary.json").read_text())
        self.assertNotIn("diagnostic_only", report)
        self.assertEqual(len(report["results"]), 9)  # four paired, four competitive, aggregate
        self.assertEqual(len(calls), 28)
        self.assertEqual(set(lane for lane, _, _ in calls),
                         {lane["name"] for lane in objectives("http2")[1]})
        self.assertEqual(len(load_jsonl(output / "accepted-competitive.jsonl")), 12)
        self.assertEqual(sampler.sample_env, {})
        self.assertFalse((output / "diagnostic.json").exists())
        self.assertIn("## http2 performance:", step_summary)
        self.assertNotIn("diagnostic_only", step_summary)

    def test_http2_diagnostic_cli_dispatch_and_pin_validation(self):
        config, _ = objectives("http2")
        pin = config["ci_policy"]["previous_release"]["sha"]
        with patch.object(sys, "argv", ["perf-audit-policy.py", "diagnostic-http2", "out",
                                       "--previous-bin", "reference", "--previous-sha", pin]), \
                patch.object(DRIVER, "run", return_value=7) as run:
            self.assertEqual(DRIVER.main(), 7)
        args = run.call_args.args[0]
        self.assertEqual((args.suite, args.previous_sha), ("http2", pin))
        self.assertEqual(run.call_args.kwargs, {"diagnostic": True})
        args.previous_sha = "0" * 40
        with patch.object(DRIVER, "Sampler") as sampler:
            with self.assertRaisesRegex(ValueError, "pinned release"):
                DRIVER.run(args, diagnostic=True)
        sampler.assert_not_called()

    def test_http2_diagnostic_workflow_is_manual_bounded_and_separate(self):
        workflow = (ROOT / ".github/workflows/http2-diagnostic.yml").read_text()
        self.assertEqual(re.search(r"(?ms)^on:\n(.*?)^permissions:", workflow)[1].strip(), "workflow_dispatch:")
        self.assertEqual(re.findall(r"^  ([a-z_]+):$", workflow.split("jobs:\n")[1], re.M), ["diagnostic"])
        self.assertEqual(re.findall(r"runs-on: (.*)", workflow), ["ubuntu-latest"])
        self.assertIn("run-name: HTTP/2 paired diagnostic", workflow)
        self.assertIn("name: qpx-http2-paired-diagnostic", workflow)
        self.assertIn("scripts/check-perf-runner.sh", workflow)
        self.assertIn("perf-audit-policy.py diagnostic-http2", workflow)
        self.assertIn("if: always()", workflow)
        self.assertIn("${{ runner.temp }}/qpx-http2-diagnostic/**", workflow)
        for forbidden in ("inputs", "matrix:", "netem", "run http2", "continue-on-error", "workflow_call"):
            self.assertNotIn(forbidden, workflow)
        config, _ = objectives("http2")
        self.assertIn("ref: " + config["ci_policy"]["previous_release"]["sha"], workflow)
        # No shell syntax errors in the new workflow's literal run blocks.
        for block in re.findall(r"(?m)^        run: \|\n((?:^          .*\n|^\n)+)", workflow):
            script = "\n".join(line[10:] for line in block.splitlines())
            process = subprocess.run(["bash", "-n"], input=script, text=True, capture_output=True)
            self.assertEqual(process.returncode, 0, process.stderr)

    def test_equal_pairs_and_competitive_misses_are_reports(self):
        for index, lane in enumerate(self.lanes):
            with self.subTest(lane=lane["name"]):
                equal, count = self.measure(lane, [pair(lane)], str(index))
                self.assertEqual((equal["status"], count), ("PASSED", 1) if lane in self.pair_lanes else ("NOT_APPLICABLE", 0))
                competitive = [record(lane, p) for p in [lane["qpx"], *lane["references"]]]
                competitive[0]["requests_per_sec"] /= 10
                competitive[0]["scheduler_queue_delay_us_per_request"] = 1e9
                write_jsonl(self.directory / f"competitive-{index}.jsonl", competitive)
                report = evaluate(load_jsonl(self.directory / f"competitive-{index}.jsonl"), lane, mode="shared")
                self.assertEqual(report["status"], "REPORT_ONLY")
                self.assertTrue(report["misses"])
                self.assertEqual(exit_code([equal, report]), 0)
                self.assertEqual(evaluate(competitive, lane, mode="controlled")["status"], "OBJECTIVE_MISS")

    def test_independent_metric_regressions_never_retry(self):
        for index, lane in enumerate(self.pair_lanes):
            for metric, value in (("throughput", .94), ("cpu", .94), ("p99", 1.11)):
                with self.subTest(lane=lane["name"], metric=metric):
                    # A tempting second equal attempt must never be reached.
                    bad = pair(lane, **{metric: value})
                    result, count = self.measure(lane, [bad, pair(lane)], f"{index}-{metric}")
                    self.assertEqual((result["status"], count, exit_code([result])), ("REGRESSED", 1, 1))

    def test_paired_confirmation_cleared_by_pass_becomes_passed(self):
        lane = self.pair_lanes[0]
        first, first_calls = self.measure(lane, [pair(lane, p99=1.2)], "confirm-cleared-first")
        self.assertEqual(first["status"], "REGRESSED")
        self.assertTrue(DRIVER.needs_confirmation(first, False))
        self.assertFalse(DRIVER.needs_confirmation(first, True))
        confirmation, _ = self.measure(lane, [pair(lane)], "confirm-cleared-confirm")
        self.assertEqual(confirmation["status"], "PASSED")
        final = DRIVER.resolve_paired_confirmation(first, confirmation, lane["policy"]["paired_regression"])
        self.assertEqual(final["status"], "PASSED")
        self.assertEqual(final["misses"], [])
        self.assertEqual(final["unconfirmed_misses"], first["misses"])
        self.assertEqual(final["confirmation"]["status"], "PASSED")
        self.assertEqual(final["confirmation"]["confirmed_metrics"], [])
        self.assertEqual(final["confirmation"]["attempt"], confirmation["attempt"])
        self.assertEqual(final["confirmation"]["different_metric_misses"], [])
        self.assertEqual(final["ratios"]["p99_latency_ratio"], 1.1)
        self.assertEqual(final["candidate_ratios"], first["ratios"])
        self.assertEqual(final["confirmation"]["ratios"], confirmation["ratios"])
        self.assertEqual(final["confirmation"]["pooled_ratios"], final["ratios"])
        self.assertEqual(exit_code([final]), 0)

    def test_paired_confirmation_same_metric_stays_regressed(self):
        lane = self.pair_lanes[0]
        first, _ = self.measure(lane, [pair(lane, p99=1.2)], "confirm-same-first")
        confirmation, _ = self.measure(lane, [pair(lane, p99=1.3)], "confirm-same-confirm")
        self.assertEqual((first["status"], confirmation["status"]), ("REGRESSED", "REGRESSED"))
        final = DRIVER.resolve_paired_confirmation(first, confirmation, lane["policy"]["paired_regression"])
        self.assertEqual(final["status"], "REGRESSED")
        self.assertEqual(final["confirmation"]["confirmed_metrics"], ["p99_latency_ratio"])
        self.assertEqual(final["confirmation"]["status"], "REGRESSED")
        self.assertEqual(final["confirmation"]["attempt"], confirmation["attempt"])
        self.assertEqual(final["ratios"]["p99_latency_ratio"], 1.25)
        self.assertEqual(final["candidate_ratios"], first["ratios"])
        self.assertEqual(final["confirmation"]["ratios"], confirmation["ratios"])
        # Only the pooled-miss metric stays in misses, at its pooled median.
        self.assertTrue(all(m.split()[0] == "p99_latency_ratio" for m in final["misses"]))
        self.assertEqual(final["misses"], ["p99_latency_ratio 1.250000 > 1.100000"])
        self.assertEqual(exit_code([final]), 1)
        # A multi-miss first run keeps only the reproduced metric as a miss.
        multi = dict(first)
        multi["misses"] = list(first["misses"]) + ["throughput_ratio 0.100000 < 0.950000"]
        cleared_part = DRIVER.resolve_paired_confirmation(multi, confirmation, lane["policy"]["paired_regression"])
        self.assertEqual(cleared_part["status"], "REGRESSED")
        self.assertEqual(cleared_part["misses"], ["p99_latency_ratio 1.250000 > 1.100000"])
        self.assertEqual(cleared_part["unconfirmed_misses"], ["throughput_ratio 0.100000 < 0.950000"])
        self.assertEqual(cleared_part["confirmation"]["different_metric_misses"], [])

    def test_paired_confirmation_invalid_never_clears_and_disjoint_miss_not_pervasive(self):
        lane = self.pair_lanes[0]
        first, _ = self.measure(lane, [pair(lane, p99=1.2)], "confirm-invalid-first")
        # Pooled verdict: a severe miss in only three of six rounds on a
        # disjoint metric is not pervasive, so it does not confirm the
        # candidate regression (the first sample's p99 miss is unconfirmed).
        different, _ = self.measure(lane, [pair(lane, throughput=0.5)], "confirm-different-confirm")
        self.assertEqual(different["status"], "REGRESSED")
        final = DRIVER.resolve_paired_confirmation(first, different, lane["policy"]["paired_regression"])
        self.assertEqual(final["status"], "PASSED")
        self.assertEqual(final["misses"], [])
        self.assertEqual(final["confirmation"]["confirmed_metrics"], [])
        self.assertEqual(final["unconfirmed_misses"], first["misses"])
        self.assertEqual(final["confirmation"]["different_metric_misses"], different["misses"])
        self.assertEqual(final["candidate_ratios"], first["ratios"])
        self.assertEqual(exit_code([final]), 0)
        # Invalid confirmations never clear a valid first regression.
        for invalid in ({"lane": lane["name"], "assessment": "paired", "mode": "shared",
                         "status": "INCONCLUSIVE", "reasons": ["pinned reference missing"], "attempt": 1},
                        {"lane": lane["name"], "assessment": "paired", "mode": "shared",
                         "status": "ERROR", "error": "sampler crashed", "attempt": 1}):
            with self.subTest(status=invalid["status"]):
                kept = DRIVER.resolve_paired_confirmation(first, invalid, lane["policy"]["paired_regression"])
                self.assertEqual(kept["status"], "REGRESSED")
                self.assertEqual(kept["misses"], first["misses"])
                self.assertNotIn("unconfirmed_misses", kept)
                self.assertEqual(kept["confirmation"]["status"], invalid["status"])
                self.assertEqual(kept["confirmation"]["confirmed_metrics"], [])
                self.assertTrue(kept["confirmation"]["reasons"])
                self.assertEqual(kept["ratios"], first["ratios"])
                self.assertEqual(exit_code([kept]), 1)

    def test_pooled_confirmation_borderline_rounds_decide_by_pooled_median(self):
        lane = self.pair_lanes[0]
        limits = lane["policy"]["paired_regression"]

        def sample(p99_rounds, misses):
            return {"status": "REGRESSED" if misses else "PASSED",
                    "misses": misses,
                    "ratios": {"throughput_ratio": 1.0, "cpu_efficiency_ratio": 1.0,
                               "p99_latency_ratio": sorted(p99_rounds)[1]},
                    "per_round_ratios": [{"throughput_ratio": 1.0, "cpu_efficiency_ratio": 1.0,
                                           "p99_latency_ratio": value} for value in p99_rounds],
                    "attempt": 1}

        # Candidate median-of-3 misses (1.104), confirmation median passes
        # (1.08): pooled median of six rounds is 1.09, inside the limit.
        first = sample([1.104, 1.09, 1.12], ["p99_latency_ratio 1.104000 > 1.100000"])
        confirmation = sample([1.08, 1.09, 1.07], [])
        final = DRIVER.resolve_paired_confirmation(first, confirmation, limits)
        self.assertEqual(final["status"], "PASSED")
        self.assertAlmostEqual(final["ratios"]["p99_latency_ratio"], 1.09)
        self.assertEqual(final["unconfirmed_misses"], first["misses"])
        # Sustained miss in both samples: pooled median 1.13 still misses.
        sustained = sample([1.15, 1.16, 1.14], ["p99_latency_ratio 1.150000 > 1.100000"])
        final = DRIVER.resolve_paired_confirmation(first, sustained, limits)
        self.assertEqual(final["status"], "REGRESSED")
        self.assertAlmostEqual(final["ratios"]["p99_latency_ratio"], 1.13)
        self.assertEqual(final["confirmation"]["confirmed_metrics"], ["p99_latency_ratio"])
        self.assertEqual(final["confirmation"]["pooled_beyond_limit_rounds"]["p99_latency_ratio"], 5)

    def test_pooled_verdict_uses_retained_rounds_and_counterexample(self):
        lane = self.pair_lanes[0]
        limits = lane["policy"]["paired_regression"]

        def sample(p99_rounds, misses):
            return {"status": "REGRESSED" if misses else "PASSED",
                    "misses": misses,
                    "ratios": {"throughput_ratio": 1.0, "cpu_efficiency_ratio": 1.0,
                               "p99_latency_ratio": sorted(p99_rounds)[1]},
                    "per_round_ratios": [{"throughput_ratio": 1.0, "cpu_efficiency_ratio": 1.0,
                                           "p99_latency_ratio": value} for value in p99_rounds],
                    "attempt": 1}

        # Retained rounds of the unchanged-revision failure (run 49210261749,
        # lane proxy_compare_http2_reverse/1048576/m=1): both sample medians
        # miss and the pooled median is 1.101997, but only 4 of 6 rounds lie
        # beyond the limit, so the miss is not pervasive and clears.
        first = sample([1.1038463620614984, 1.1175667236279536, 1.0444536462542324],
                       ["p99_latency_ratio 1.103846 > 1.100000"])
        confirmation = sample([1.0409624633903862, 1.1442648398744644, 1.1001476228673888],
                              ["p99_latency_ratio 1.100148 > 1.100000"])
        final = DRIVER.resolve_paired_confirmation(first, confirmation, limits)
        self.assertEqual(final["status"], "PASSED")
        self.assertAlmostEqual(final["ratios"]["p99_latency_ratio"], 1.1019969924644437)
        self.assertEqual(final["confirmation"]["pooled_beyond_limit_rounds"]["p99_latency_ratio"], 4)
        self.assertEqual(final["unconfirmed_misses"], first["misses"])
        # Auditor counterexample: confirmation median passes (1.099) yet the
        # pooled median misses (1.101) with only 3 of 6 rounds beyond.
        first = sample([1.103, 1.103, 1.099], ["p99_latency_ratio 1.103000 > 1.100000"])
        confirmation = sample([1.103, 1.099, 1.099], [])
        final = DRIVER.resolve_paired_confirmation(first, confirmation, limits)
        self.assertEqual(final["status"], "PASSED")
        self.assertAlmostEqual(final["ratios"]["p99_latency_ratio"], 1.101)
        self.assertEqual(final["confirmation"]["pooled_beyond_limit_rounds"]["p99_latency_ratio"], 3)
        # Severe reproducible median regression: both sample medians and
        # the pooled median are 2.0 against the 1.10 limit even though
        # two rounds fall inside it; the median's excess beyond the limit
        # (0.90) exceeds the worst round's shortfall (0.10), so it stays
        # REGRESSED. Mirrored on a minimum metric below.
        first = sample([2.0, 2.0, 1.0], ["p99_latency_ratio 2.000000 > 1.100000"])
        confirmation = sample([2.0, 2.0, 1.0], ["p99_latency_ratio 2.000000 > 1.100000"])
        final = DRIVER.resolve_paired_confirmation(first, confirmation, limits)
        self.assertEqual(final["status"], "REGRESSED")
        self.assertAlmostEqual(final["ratios"]["p99_latency_ratio"], 2.0)
        self.assertEqual(final["confirmation"]["pooled_beyond_limit_rounds"]["p99_latency_ratio"], 4)

        def tp_sample(tp_rounds, misses):
            return {"status": "REGRESSED" if misses else "PASSED",
                    "misses": misses,
                    "ratios": {"throughput_ratio": sorted(tp_rounds)[1], "cpu_efficiency_ratio": 1.0,
                               "p99_latency_ratio": 1.0},
                    "per_round_ratios": [{"throughput_ratio": value, "cpu_efficiency_ratio": 1.0,
                                           "p99_latency_ratio": 1.0} for value in tp_rounds],
                    "attempt": 1}

        first = tp_sample([0.5, 0.5, 1.0], ["throughput_ratio 0.500000 < 0.950000"])
        confirmation = tp_sample([0.5, 0.5, 1.0], ["throughput_ratio 0.500000 < 0.950000"])
        final = DRIVER.resolve_paired_confirmation(first, confirmation, limits)
        self.assertEqual(final["status"], "REGRESSED")
        self.assertAlmostEqual(final["ratios"]["throughput_ratio"], 0.5)

    def test_confirm_paired_lane_writes_confirmation_and_switches_verdict(self):
        lane = self.pair_lanes[0]
        first, _ = self.measure(lane, [pair(lane, p99=1.2)], "confirm-helper-first")
        self.assertEqual(first["status"], "REGRESSED")
        calls = []

        def confirm_measure(_lane, _paired, directory):
            calls.append(directory)
            return pair(lane)

        lane_dir = self.directory / "confirm-helper-lane"
        final, confirmation = DRIVER.confirm_paired_lane(
            lane, first, confirm_measure, "shared", lane_dir)
        self.assertEqual((final["status"], confirmation["status"]), ("PASSED", "PASSED"))
        # Final ratios are the pooled median over candidate + confirmation
        # rounds (p99: median of 1.2 x3 and 1.0 x3 is exactly the 1.10 limit).
        self.assertEqual(final["ratios"]["p99_latency_ratio"], 1.1)
        self.assertEqual(final["candidate_ratios"], first["ratios"])
        self.assertEqual(len(final["per_round_ratios"]), 6)
        self.assertEqual(len(calls), 1)
        evidence = lane_dir / "paired-confirmation" / "confirmation.json"
        self.assertTrue(evidence.is_file())
        self.assertTrue((lane_dir / "paired-confirmation" / "attempt-1" / "measurements.jsonl").is_file())
        data = json.loads(evidence.read_text())
        self.assertEqual((data["final_status"], data["confirmation_status"]), ("PASSED", "PASSED"))
        self.assertEqual(data["confirmation"]["ratios"], confirmation["ratios"])

    def test_confirm_paired_lane_requires_second_session_reproduction(self):
        lane = self.pair_lanes[0]

        def sequence_measure(payloads):
            calls = []

            def measure(_lane, _paired, directory):
                calls.append(directory)
                return payloads[len(calls) - 1]

            return measure, calls

        # A pervasive first-session regression that a fresh second session
        # does not reproduce clears; first-session misses stay visible.
        first, _ = self.measure(lane, [pair(lane, p99=1.2)], "confirm-session-clear-first")
        measure, calls = sequence_measure([pair(lane, p99=1.3), pair(lane)])
        final, _ = DRIVER.confirm_paired_lane(
            lane, first, measure, "shared", self.directory / "confirm-session-clear")
        self.assertEqual(final["status"], "PASSED")
        self.assertEqual(final["misses"], [])
        self.assertEqual(final["unconfirmed_misses"], ["p99_latency_ratio 1.250000 > 1.100000"])
        self.assertEqual(final["confirmation"]["confirmed_metrics"], [])
        self.assertEqual(final["confirmation"]["second_session"]["status"], "PASSED")
        self.assertEqual(len(calls), 2)
        data = json.loads((self.directory / "confirm-session-clear" / "paired-confirmation" / "confirmation.json").read_text())
        self.assertEqual(data["second_session_status"], "PASSED")

        # A regression reproduced in the second session stays REGRESSED.
        first, _ = self.measure(lane, [pair(lane, p99=1.2)], "confirm-session-stay-first")
        measure, calls = sequence_measure([pair(lane, p99=1.3), pair(lane, p99=1.2), pair(lane, p99=1.25)])
        final, _ = DRIVER.confirm_paired_lane(
            lane, first, measure, "shared", self.directory / "confirm-session-stay")
        self.assertEqual(final["status"], "REGRESSED")
        self.assertEqual(final["confirmation"]["second_session"]["status"], "REGRESSED")
        self.assertEqual(final["confirmation"]["second_session"]["confirmed_metrics"], ["p99_latency_ratio"])
        self.assertEqual(len(calls), 3)

        # An inconclusive second session never clears a first-session regression.
        first, _ = self.measure(lane, [pair(lane, p99=1.2)], "confirm-session-inconclusive-first")
        invalid_candidate = pair(lane, throughput=.5, spread=2000, invalid_role="current")
        measure, calls = sequence_measure([pair(lane, p99=1.3), invalid_candidate])
        final, _ = DRIVER.confirm_paired_lane(
            lane, first, measure, "shared", self.directory / "confirm-session-inconclusive")
        self.assertEqual(final["status"], "REGRESSED")
        self.assertEqual(final["confirmation"]["second_session"]["status"], "INCONCLUSIVE")
        self.assertEqual(len(calls), 2)

        # A different metric regressing in the second session does not
        # reproduce the first session's miss.
        first, _ = self.measure(lane, [pair(lane, p99=1.2)], "confirm-session-disjoint-first")
        measure, calls = sequence_measure(
            [pair(lane, p99=1.3), pair(lane, throughput=0.5), pair(lane, throughput=0.5)])
        final, _ = DRIVER.confirm_paired_lane(
            lane, first, measure, "shared", self.directory / "confirm-session-disjoint")
        self.assertEqual(final["status"], "PASSED")
        self.assertEqual(final["confirmation"]["confirmed_metrics"], [])
        self.assertEqual(final["confirmation"]["second_session"]["confirmed_metrics"], ["throughput_ratio"])
        self.assertEqual(final["confirmation"]["second_session_only_metrics"], ["throughput_ratio"])
        self.assertEqual(len(calls), 3)

        # Partial overlap keeps only the reproduced metric as a miss.
        first, _ = self.measure(lane, [pair(lane, p99=1.2, throughput=0.5)], "confirm-session-partial-first")
        measure, calls = sequence_measure(
            [pair(lane, p99=1.3, throughput=0.5), pair(lane, p99=1.2), pair(lane, p99=1.25)])
        final, _ = DRIVER.confirm_paired_lane(
            lane, first, measure, "shared", self.directory / "confirm-session-partial")
        self.assertEqual(final["status"], "REGRESSED")
        self.assertTrue(all(m.split()[0] == "p99_latency_ratio" for m in final["misses"]))
        self.assertTrue(any(m.split()[0] == "throughput_ratio" for m in final["unconfirmed_misses"]))
        self.assertEqual(final["confirmation"]["confirmed_metrics"], ["p99_latency_ratio"])

        # A failed second in-session confirmation is absence of
        # evidence, not a measured disjoint regression: it never clears.
        def error_records():
            records = pair(lane)
            records[0]["non_2xx_responses"] = 1
            return records

        first, _ = self.measure(lane, [pair(lane, p99=1.2)], "confirm-session-confirmerror-first")
        measure, calls = sequence_measure([pair(lane, p99=1.3), pair(lane, p99=1.2), error_records()])
        final, _ = DRIVER.confirm_paired_lane(
            lane, first, measure, "shared", self.directory / "confirm-session-confirmerror")
        self.assertEqual(final["status"], "REGRESSED")
        self.assertEqual(final["confirmation"]["second_session"]["status"], "REGRESSED")
        self.assertEqual(final["confirmation"]["second_session"]["confirmed_metrics"], [])
        self.assertEqual(len(calls), 3)

        # The same ambiguity on the first session: its confirmation
        # errored, so there are no first-session confirmed metrics to
        # compare; a regressed second session never clears it.
        first, _ = self.measure(lane, [pair(lane, p99=1.2)], "confirm-session-firsterror-first")
        measure, calls = sequence_measure([error_records(), pair(lane, p99=1.2), pair(lane, p99=1.25)])
        final, _ = DRIVER.confirm_paired_lane(
            lane, first, measure, "shared", self.directory / "confirm-session-firsterror")
        self.assertEqual(final["status"], "REGRESSED")
        self.assertEqual(len(calls), 3)

        # A passing second sample does not clear a first session whose
        # own confirmation errored: that session was never resolved.
        first, _ = self.measure(lane, [pair(lane, p99=1.2)], "confirm-session-firsterror-pass-first")
        measure, calls = sequence_measure([error_records(), pair(lane)])
        final, _ = DRIVER.confirm_paired_lane(
            lane, first, measure, "shared", self.directory / "confirm-session-firsterror-pass")
        self.assertEqual(final["status"], "REGRESSED")
        self.assertEqual(final["confirmation"]["second_session"]["status"], "PASSED")
        self.assertEqual(len(calls), 2)

    def test_second_session_uses_counterbalanced_order_and_restores(self):
        lane = self.pair_lanes[0]
        first, _ = self.measure(lane, [pair(lane, p99=1.2)], "confirm-order-first")
        seen = []
        payloads = [pair(lane, p99=1.3), pair(lane, p99=1.2), pair(lane, p99=1.25)]

        def measure(_lane, _paired, _directory):
            seen.append(getattr(measure, "pair_order", None))
            return payloads[len(seen) - 1]

        final, _ = DRIVER.confirm_paired_lane(
            lane, first, measure, "shared", self.directory / "confirm-order-lane")
        # A sustained miss still fails under the counterbalanced schedule.
        self.assertEqual(final["status"], "REGRESSED")
        self.assertEqual(seen, [None, DRIVER.MIRRORED_ORDER, DRIVER.MIRRORED_ORDER])
        self.assertEqual(measure.pair_order, DRIVER.ORDER)

    def test_pair_validation_accepts_mirrored_order(self):
        lane = self.pair_lanes[0]
        mirrored = [["previous", "current"], ["current", "previous"], ["previous", "current"]]
        records = pair(lane)
        for record in records:
            record["pair_order"] = mirrored
        self.assertEqual(evaluate(records, lane, True)["status"], "PASSED")
        bogus = pair(lane)
        for record in bogus:
            record["pair_order"] = [["current", "previous"]] * 3
        with self.assertRaisesRegex(ValueError, "alternating order"):
            evaluate(bogus, lane, True)

    def test_paired_confirmation_never_runs_for_passed_or_competitive(self):
        lane = self.pair_lanes[0]
        passed, _ = self.measure(lane, [pair(lane)], "confirm-passed-first")
        self.assertEqual(passed["status"], "PASSED")
        self.assertFalse(DRIVER.needs_confirmation(passed, False))
        calls = []

        def counting_measure(_lane, _paired, directory):
            calls.append(directory)
            raise AssertionError("confirmation must not run for a PASSED pair")

        final, confirmation = DRIVER.confirm_paired_lane(
            lane, passed, counting_measure, "shared", self.directory / "confirm-passed-lane")
        self.assertEqual((final, confirmation), (passed, None))
        self.assertEqual(calls, [])
        competitive = dict(passed)
        competitive["assessment"] = "competitive"
        competitive["status"] = "REGRESSED"
        self.assertFalse(DRIVER.needs_confirmation(competitive, False))
        regressed, _ = self.measure(lane, [pair(lane, p99=1.2)], "confirm-gate-first")
        self.assertFalse(DRIVER.needs_confirmation(regressed, True))

    def test_only_invalid_pinned_reference_spread_is_retried(self):
        for index, lane in enumerate(self.pair_lanes):
            candidate_invalid = pair(lane, throughput=.5, spread=2000, invalid_role="current")
            result = evaluate(candidate_invalid, lane, True)
            self.assertEqual(result["status"], "INCONCLUSIVE")
            self.assertNotIn("ratios", result)
            # Candidate variance can itself be a regression; a later attractive
            # sample must not erase this inconclusive measurement.
            candidate, count = self.measure(
                lane, [candidate_invalid, pair(lane)], f"{index}-candidate-inconclusive"
            )
            self.assertEqual((candidate["status"], count, exit_code([candidate])), ("INCONCLUSIVE", 1, 0))
            self.assertEqual(summary([candidate])["status"], "INCONCLUSIVE")

            reference_invalid = pair(lane, throughput=.5, spread=2000, invalid_role="previous")
            result = evaluate(reference_invalid, lane, True)
            self.assertEqual(result["status"], "RETRYABLE_INVALID")
            self.assertNotIn("ratios", result)
            valid, count = self.measure(
                lane, [reference_invalid, pair(lane)], f"{index}-reference-recovered"
            )
            self.assertEqual((valid["status"], count), ("PASSED", 2))
            bad, count = self.measure(
                lane, [reference_invalid, pair(lane, p99=1.2), pair(lane)], f"{index}-reference-bad"
            )
            self.assertEqual((bad["status"], count), ("REGRESSED", 2))
            exhausted, count = self.measure(
                lane, [reference_invalid] * 3, f"{index}-reference-exhausted"
            )
            self.assertEqual((exhausted["status"], count, exit_code([exhausted])), ("INCONCLUSIVE", 3, 0))
            self.assertEqual(summary([exhausted])["status"], "INCONCLUSIVE")
            self.assertEqual(summary([exhausted])["coverage"]["valid"], 0)
            self.assertTrue(summary([exhausted])["coverage"]["unmeasured"])

    def test_regression_survives_another_inconclusive_lane(self):
        self.assertEqual(exit_code([{"status": "unknown"}]), 1)
        bad, _ = self.measure(self.lanes[0], [pair(self.lanes[0], p99=1.2)], "bad")
        invalid, _ = self.measure(self.lanes[1], [pair(self.lanes[1], spread=2000)] * 3, "invalid")
        report = summary([bad, invalid])
        write_json(self.directory / "mixed-summary.json", report)
        self.assertEqual((report["status"], exit_code([bad, invalid])), ("FAILED", 1))
        self.assertEqual(report["coverage"]["valid"], 1)

    def test_missing_corrupt_wrong_response_and_schema_are_errors(self):
        lane = self.lanes[0]
        broken = pair(lane, spread=2000)
        broken[0]["bad_length_responses"] = 1  # candidate error outranks spread, no retry
        malformed = pair(lane)
        malformed[0]["requests_per_sec"] = "NaN"
        schema = pair(lane)
        schema[0]["benchmark_schema_version"] = 999
        cases = (([pair(lane)[0]], "INCONCLUSIVE", 0), ("{bad-json\n", "ERROR", 1),
                 (broken, "ERROR", 1), (malformed, "ERROR", 1), (schema, "ERROR", 1),
                 ("[]\n", "ERROR", 1), ("", "ERROR", 1))
        for index, (payload, expected, code) in enumerate(cases):
            result, count = self.measure(lane, [payload, pair(lane)], str(index))
            self.assertEqual((result["status"], count, exit_code([result])), (expected, 1, code))
        for index, payload in enumerate((pair(lane) * 2, pair(lane))):
            if index == 1:
                payload[1]["source_sha"] = "b" * 40
            result, _ = self.measure(lane, [payload], f"identity-{index}")
            self.assertEqual(result["status"], "ERROR")

    def test_competitive_candidate_spread_is_not_retried_but_reference_spread_is(self):
        for index, lane in enumerate(self.lanes):
            valid = [record(lane, p) for p in [lane["qpx"], *lane["references"]]]
            candidate_invalid = copy.deepcopy(valid)
            candidate_invalid[0]["sample_spread"]["requests_per_sec_ratio"] = 2000
            result, count = self.measure(
                lane, [candidate_invalid, valid], f"{index}-candidate", paired=False
            )
            self.assertEqual((result["status"], count, exit_code([result])), ("INCONCLUSIVE", 1, 0))
            self.assertEqual(summary([result])["status"], "INCONCLUSIVE")

            reference_invalid = copy.deepcopy(valid)
            reference_invalid[-1]["sample_spread"]["requests_per_sec_ratio"] = 2000
            result, count = self.measure(
                lane, [reference_invalid, valid], f"{index}-reference", paired=False
            )
            self.assertEqual((result["status"], count), ("REPORT_ONLY", 2))

    def test_public_checker_entrypoints_and_historical_reports(self):
        for kind, script in (("proxy", "compare-proxy-baseline.sh"), ("origin", "check-origin-cache-performance.sh"), ("http2", "check-http2-performance.sh")):
            lanes = objectives(kind)[1]
            records = [record(lane, p) for lane in lanes for p in [lane["qpx"], *lane["references"]]]
            source = self.directory / f"{kind}.jsonl"
            write_jsonl(source, records)
            process = subprocess.run([str(ROOT / "scripts" / script), str(source)], text=True, capture_output=True)
            self.assertEqual(process.returncode, 0, process.stderr + process.stdout)
            self.assertEqual(json.loads(process.stdout)["status"], "COMPLETE")
            reference_invalid = copy.deepcopy(records)
            reference_invalid[1]["non_2xx_responses"] = 1
            write_jsonl(source, reference_invalid)
            process = subprocess.run([str(ROOT / "scripts" / script), str(source)], text=True, capture_output=True)
            self.assertEqual(process.returncode, 0, process.stderr + process.stdout)
            self.assertEqual(json.loads(process.stdout)["status"], "INCONCLUSIVE")
            candidate_invalid = copy.deepcopy(records)
            candidate_invalid[0]["non_2xx_responses"] = 1
            write_jsonl(source, candidate_invalid)
            process = subprocess.run([str(ROOT / "scripts" / script), str(source)], text=True, capture_output=True)
            self.assertEqual(process.returncode, 1, process.stderr + process.stdout)
            source.write_text("{bad-json\n")
            self.assertEqual(subprocess.run([str(ROOT / "scripts" / script), str(source)], capture_output=True).returncode, 1)
        # An absent file is an error, never a spread event.
        process = subprocess.run([str(ROOT / "scripts/check-http2-performance.sh"), str(self.directory / "missing")], capture_output=True)
        self.assertEqual(process.returncode, 1)

    def test_scheduler_queue_delay_never_gates_controlled_assessment(self):
        for lane in self.lanes:
            records = [record(lane, p) for p in [lane["qpx"], *lane["references"]]]
            qpx = records[0]
            qpx.update(requests_per_sec=10000, requests_per_cpu_second=10000,
                       requests_per_total_cpu_second=10000, latency_p99_ms=.001,
                       mean_time_per_request_ms=.001, latency_max_ms=.001,
                       scheduler_queue_delay_us_per_request=1e9)
            report = evaluate(records, lane, mode="controlled")
            self.assertEqual(report["status"], "REPORT_ONLY")
            self.assertEqual(report["misses"], [])
            self.assertGreater(report["diagnostics"]["scheduler_queue_delay_ratio"], 1)

    def test_pair_sampler_interleaves_and_records_every_round(self):
        # Includes origin-local, hit and miss: three samples of one qpx role
        # must not be unpacked or worker-checked as a qpx/reference pair.
        for lane in self.pair_lanes:
            with self.subTest(lane=lane["name"]):
                sampler = fixture_sampler(lane)
                calls = []
                def singleton(lane, role, paired, directory):
                    calls.append(role)
                    result = record(lane, lane["qpx"])
                    result.update(sample_attempts=1, valid_samples=1)
                    return [result]
                sampler.sample = singleton
                records = sampler(lane, True, self.directory)
                self.assertEqual(calls, [r for round_ in ORDER for r in round_])
                self.assertEqual(evaluate(records, lane, True)["status"], "PASSED")
                self.assertEqual(len(records[0]["paired_metric_ratios"]), 3)

    def test_origin_same_role_aggregation_still_checks_consistency(self):
        lane = objectives("origin")[1][0]
        samples = [record(lane, lane["qpx"]) for _ in range(3)]
        self.assertEqual(DRIVER.aggregate(samples, lane)["valid_samples"], 3)
        for field, value in (("concurrency", 32), ("role_workers", 4), ("blocking_workers", 99),
                             ("proxy", lane["references"][0]), ("execution_model", "thread-per-request")):
            broken = copy.deepcopy(samples)
            broken[-1][field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                DRIVER.aggregate(broken, lane)
        # Competitive checks remain distinct and still reject worker mismatch.
        competitive = [record(lane, p) for p in [lane["qpx"], *lane["references"]]]
        competitive[1]["role_workers"] += 1
        with self.assertRaises(ValueError):
            evaluate(competitive, lane)

    def test_not_applicable_pairs_only_skip_declared_pin_bound_lanes(self):
        skipped_lanes = [lane for lane in self.lanes if lane not in self.pair_lanes]
        self.assertEqual([(lane["bench"], lane["body_bytes"]) for lane in skipped_lanes],
                         [(bench, size) for bench in ("origin_webdav_http1", "feature_rich_cache_hit_http1")
                          for size in (1024, 1048576)])
        results = []
        for index, lane in enumerate(skipped_lanes):
            skipped, count = self.measure(lane, [], str(index))
            self.assertEqual((skipped["status"], count), ("NOT_APPLICABLE", 0))
            self.assertTrue(skipped["reason"])
            self.assertEqual(skipped["previous_sha"], lane["policy"]["previous_release"]["sha"])
            self.assertEqual(evaluate([], lane, True), skipped)
            self.assertTrue((self.directory / str(index) / "result.json").is_file())
            valid = [record(lane, p) for p in [lane["qpx"], *lane["references"]]]
            competitive, count = self.measure(lane, [valid], f"competitive-{index}", paired=False)
            self.assertEqual((competitive["status"], count), ("REPORT_ONLY", 1))
            results += [skipped, competitive]
        report = summary(results)
        self.assertEqual(report["status"], "COMPLETE")
        self.assertEqual((report["coverage"]["declared"], report["coverage"]["required"], report["coverage"]["valid"]), (8, 4, 4))
        self.assertEqual(len(report["coverage"]["not_applicable"]), 4)
        self.assertEqual(report["coverage"]["unmeasured"], [])
        config = json.loads((ROOT / "perf/origin-cache-performance-objectives.json").read_text())
        for index, changes in enumerate(({"previous_sha": "a" * 40}, {"applicable": "false"}, {"reason": ""})):
            broken = copy.deepcopy(config)
            broken["lanes"][1]["pair_compatibility"].update(changes)
            path = self.directory / f"bad-compatibility-{index}.json"
            write_json(path, broken)
            with self.assertRaises(ValueError):
                objectives("origin", path)

    def test_sampler_exit_75_retries_only_competitive_not_qpx_pairs(self):
        for kind in ("proxy", "http2"):
            lane = objectives(kind)[1][0]
            sampler = fixture_sampler(lane)
            for status, paired, expected, attempts in ((75, False, "INCONCLUSIVE", 3), (1, False, "ERROR", 1),
                                                      (75, True, "ERROR", 1), (1, True, "ERROR", 1)):
                with patch.object(DRIVER.subprocess, "run", return_value=SimpleNamespace(returncode=status)) as run:
                    result = bounded_measure(lane, paired, sampler, self.directory / f"{kind}-{status}-{paired}")
                self.assertEqual((result["status"], run.call_count), (expected, attempts))
                self.assertEqual(exit_code([result]), 0 if expected == "INCONCLUSIVE" else 1)
            # Neither previous nor current qpx can request a functional retry.
            for role in ("current", "previous"):
                with patch.object(DRIVER.subprocess, "run", return_value=SimpleNamespace(returncode=75)):
                    with self.assertRaises(ValueError) as error:
                        sampler.sample(lane, role, True, self.directory / f"{kind}-{role}")
                self.assertNotIsInstance(error.exception, DRIVER.RetryableInvalid)
            calls = []
            def invalid_then_valid(command, **kwargs):
                calls.append(command)
                if len(calls) == 1:
                    return SimpleNamespace(returncode=75)
                write_jsonl(command[-1], [record(lane, p) for p in [lane["qpx"], *lane["references"]]])
                return SimpleNamespace(returncode=0)
            with patch.object(DRIVER.subprocess, "run", side_effect=invalid_then_valid):
                result = bounded_measure(lane, False, sampler, self.directory / f"{kind}-recovered")
            self.assertEqual((result["status"], len(calls), result["attempt"]), ("REPORT_ONLY", 2, 2))

    def test_competitive_sampler_error_with_valid_candidate_is_inconclusive(self):
        for kind in ("proxy", "http2"):
            lane = objectives(kind)[1][0]
            sampler = fixture_sampler(lane)

            def reference_failure(command, **_kwargs):
                write_jsonl(command[-1], [record(lane, lane["qpx"])])
                return SimpleNamespace(returncode=1)

            with patch.object(DRIVER.subprocess, "run", side_effect=reference_failure):
                result = bounded_measure(lane, False, sampler,
                                         self.directory / f"{kind}-reference-command-failure", mode="shared")
            self.assertEqual((result["status"], exit_code([result])), ("INCONCLUSIVE", 0))
            self.assertIn("competitive sampler exited 1", result["reasons"][0])
            self.assertIn("missing measurement", result["reasons"][0])

            def candidate_failure(command, **_kwargs):
                invalid = record(lane, lane["qpx"])
                invalid["non_2xx_responses"] = 1
                write_jsonl(command[-1], [invalid])
                return SimpleNamespace(returncode=1)

            with patch.object(DRIVER.subprocess, "run", side_effect=candidate_failure):
                result = bounded_measure(lane, False, sampler,
                                         self.directory / f"{kind}-candidate-command-failure", mode="shared")
            self.assertEqual((result["status"], exit_code([result])), ("ERROR", 1))

    def test_invalid_pinned_reference_is_inconclusive_and_nonblocking(self):
        for kind in ("proxy", "http2"):
            lane = objectives(kind)[1][0]
            sampler = fixture_sampler(lane)
            with patch.object(DRIVER.subprocess, "run", return_value=SimpleNamespace(returncode=1)):
                with self.assertRaises(DRIVER.InconclusiveReference):
                    sampler.sample(lane, "previous", True, self.directory / f"{kind}-reference-process")

            calls = []
            def candidate_then_reference_fails(command, env, **_kwargs):
                calls.append(env["QPXD_BIN"])
                if env["QPXD_BIN"] == str(sampler.binaries["current"]):
                    write_jsonl(command[-1], [record(lane, lane["qpx"])])
                    return SimpleNamespace(returncode=0)
                return SimpleNamespace(returncode=1)

            # A valid candidate sample followed by an invalid pinned reference
            # leaves the pair inconclusive; it never retries the candidate.
            with patch.object(DRIVER.subprocess, "run", side_effect=candidate_then_reference_fails):
                result = bounded_measure(lane, True, sampler,
                                         self.directory / f"{kind}-reference-no-retry", mode="shared")
            self.assertEqual((result["status"], result["attempt"], exit_code([result])), ("INCONCLUSIVE", 1, 0))
            self.assertIn("pinned reference measurement unavailable", result["reasons"][0])
            self.assertEqual(len(calls), 2)
            self.assertEqual(summary([result])["coverage"]["unmeasured"], [f'{lane["name"]}:paired'])

    def test_both_qpx_roles_functional_failures_never_retry(self):
        for kind in ("proxy", "http2"):
            lane = objectives(kind)[1][0]
            for role in (0, 1):
                invalid = pair(lane)
                invalid[role]["non_2xx_responses"] = 1
                result, count = self.measure(lane, [invalid, pair(lane)], f"{kind}-{role}")
                expected = "ERROR" if role == 0 else "INCONCLUSIVE"
                self.assertEqual((result["status"], count), (expected, 1))
                self.assertEqual(exit_code([result]), 1 if role == 0 else 0)

    def test_incomplete_lanes_still_validate_available_consistency_and_pair_identity(self):
        lane = next(lane for lane in self.lanes if lane["kind"] == "proxy")
        self.assertEqual(lane["references"][-1], "lighttpd")
        records = [record(lane, proxy) for proxy in [lane["qpx"], *lane["references"]]]
        incomplete = copy.deepcopy(records[:-1])  # lighttpd is unavailable
        direct_backend = next(r for r in incomplete if r["proxy"] == "direct-backend")
        direct_backend["concurrency"] = 65
        with self.assertRaisesRegex(ValueError, "records disagree on concurrency"):
            evaluate(incomplete, lane, mode="shared")

        paired_lane = self.pair_lanes[0]
        current_only = pair(paired_lane)[0]
        result = evaluate([current_only], paired_lane, paired=True, mode="shared")
        self.assertEqual((result["status"], exit_code([result])), ("INCONCLUSIVE", 0))

        invalid_identity = copy.deepcopy(current_only)
        invalid_identity["source_sha"] = "not-a-source-sha"
        with self.assertRaisesRegex(ValueError, "pair is missing source_sha"):
            evaluate([invalid_identity], paired_lane, paired=True, mode="shared")

    def test_incomplete_competitive_lanes_are_reported_without_blocking(self):
        for lane in self.lanes:
            records = [record(lane, proxy) for proxy in [lane["qpx"], *lane["references"]]]
            incomplete = copy.deepcopy(records[:-1])
            result = evaluate(incomplete, lane, mode="shared")
            self.assertEqual((result["status"], exit_code([result])), ("INCONCLUSIVE", 0))
            self.assertTrue(result["reasons"])
            self.assertEqual(summary([result])["status"], "INCONCLUSIVE")
            unstable_candidate = copy.deepcopy(incomplete)
            unstable_candidate[0]["sample_spread"]["latency_p99_ratio"] = 2000
            result = evaluate(unstable_candidate, lane, mode="shared")
            self.assertEqual((result["status"], exit_code([result])), ("INCONCLUSIVE", 0))
            self.assertTrue(any(lane["qpx"] in reason for reason in result["reasons"]))
            if lane["kind"] == "http2":
                config, _ = objectives("http2")
                aggregate = DRIVER.http2_aggregate(config, [result])
                report = summary([result, aggregate])
                self.assertEqual((aggregate["status"], report["status"], exit_code([result, aggregate])),
                                 ("INCONCLUSIVE", "INCONCLUSIVE", 0))

            invalid_reference = copy.deepcopy(records)
            invalid_reference[1]["non_2xx_responses"] = 1
            result = evaluate(invalid_reference, lane, mode="shared")
            self.assertEqual((result["status"], exit_code([result])), ("INCONCLUSIVE", 0))

            invalid_candidate = copy.deepcopy(records)
            invalid_candidate[0]["non_2xx_responses"] = 1
            result, _ = self.measure(lane, [invalid_candidate], f"{lane['name']}-bad-candidate", paired=False)
            self.assertEqual((result["status"], exit_code([result])), ("ERROR", 1))

class SamplerScriptTests(unittest.TestCase):
    """Execute real sampler functions with deterministic tool/proc fixtures."""
    def setUp(self):
        self.directory = ARTIFACTS / self._testMethodName
        self.directory.mkdir(parents=True)

    def test_bounded_log_artifact_counts_unterminated_final_record(self):
        function = shell_function("perf-audit-proxy-compare.sh", "copy_bounded_log_artifact")
        cases = (
            ("five-terminated", b"one\ntwo\nthree\nfour\nfive\n", b"one\ntwo\nfour\nfive\n"),
            ("five-unterminated", b"one\ntwo\nthree\nfour\nfive", b"one\ntwo\nfour\nfive"),
            ("four-unterminated", b"one\ntwo\nthree\nfour", b"one\ntwo\nthree\nfour"),
        )
        for name, source_bytes, expected_bytes in cases:
            with self.subTest(name=name):
                source = self.directory / f"{name}.log"
                destination = self.directory / f"{name}.sample.log"
                source.write_bytes(source_bytes)
                script = (
                    "set -euo pipefail\nARTIFACT_LOG_HEAD_LINES=2\nARTIFACT_LOG_TAIL_LINES=2\n"
                    + function
                    + '\ncopy_bounded_log_artifact "$1" "$2"\n'
                )
                process = subprocess.run(
                    ["bash", "-c", script, "log-sample-test", str(source), str(destination)],
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(process.returncode, 0, process.stderr)
                self.assertEqual(destination.read_bytes(), expected_bytes)

    def test_cache_admission_metric_parser_and_zero_status_fail_closed(self):
        functions = "\n".join(
            shell_function("perf-audit-proxy-compare.sh", name)
            for name in ("parse_cache_admission_metric", "require_cache_admission_metric_zero")
        )
        cases = (
            ("# TYPE qpx_cache_writeback_admission_rejections_total counter\nqpx_cache_writeback_admission_rejections_total 0\n", 0),
            ("qpx_cache_writeback_admission_rejections_total 000\n", 0),
            ("qpx_cache_writeback_admission_rejections_total 2\n", 1),
            ("other_metric 0\n", 1),
            ("qpx_cache_writeback_admission_rejections_total nope\n", 1),
            ("qpx_cache_writeback_admission_rejections_total 0.0\n", 1),
            ("qpx_cache_writeback_admission_rejections_total 0\nqpx_cache_writeback_admission_rejections_total 0\n", 1),
        )
        for index, (content, expected) in enumerate(cases):
            with self.subTest(content=content):
                metric_file = self.directory / f"admission-{index}.prom"
                metric_file.write_text(content)
                process = subprocess.run(
                    ["bash", "-c", functions + "\nrequire_cache_admission_metric_zero \"$1\"", "metric-test", str(metric_file)],
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(process.returncode, expected, process.stderr)
                if expected == 0:
                    self.assertEqual(process.stdout.strip(), "0")
                elif " 2\n" in content:
                    self.assertIn("nonzero", process.stderr)
                else:
                    self.assertIn("missing or malformed", process.stderr)

    def test_paired_cache_admission_metric_is_current_candidate_only(self):
        lane = next(
            lane for lane in objectives("origin")[1]
            if lane["bench"] == "proxy_cache_miss_http1" and lane["qpx"] == "qpxd-cache"
        )
        sampler = fixture_sampler(lane)
        observed_env = []
        for role in ("current", "previous"):
            directory = self.directory / role

            def fake_sampler(command, env, **_kwargs):
                observed_env.append((role, env.copy()))
                log_dir = Path(env["QPX_PROXY_COMPARE_LOG_DIR"])
                log_dir.mkdir(parents=True)
                (log_dir / "qpxd-cache.log").write_text("")
                result = record(lane, lane["qpx"])
                if role == "current":
                    result["cache_writeback_admission_rejections"] = 0
                write_jsonl(command[-1], [result])
                return SimpleNamespace(returncode=0)

            with patch.object(DRIVER.subprocess, "run", side_effect=fake_sampler):
                sampler.sample(lane, role, True, directory)
        current_env = observed_env[0][1]
        previous_env = observed_env[1][1]
        self.assertEqual(current_env["QPX_PROXY_COMPARE_CACHE_ADMISSION_METRICS_PORT"], "19093")
        self.assertNotIn("QPX_PROXY_COMPARE_CACHE_ADMISSION_METRICS_PORT", previous_env)
        validation = json.loads(
            (self.directory / "current/cache-writeback-admission-validation.json").read_text()
        )
        self.assertEqual(validation["status"], "zero_rejections_observed")
        self.assertTrue((self.directory / "current/cache-writeback-validation.json").is_file())
        self.assertTrue((self.directory / "previous/cache-writeback-validation.json").is_file())
        self.assertFalse(
            (self.directory / "previous/cache-writeback-admission-validation.json").exists()
        )

    def test_competitive_cache_admission_metric_requires_candidate_zero(self):
        lane = next(
            lane for lane in objectives("origin")[1]
            if lane["bench"] == "proxy_cache_miss_http1" and lane["qpx"] == "qpxd-cache"
        )
        sampler = fixture_sampler(lane)
        metric = "cache_writeback_admission_rejections"
        for name, evidence, status, validation_status, reason in (
            ("zero", {metric: 0}, "REPORT_ONLY", "zero_rejections_observed", None),
            ("nonzero", {metric: 2}, "INCONCLUSIVE", "rejections_observed", "2 cache writeback admission rejection(s)"),
            ("missing", {}, "INCONCLUSIVE", "unestablished", "metric is missing or malformed"),
            ("malformed", {metric: "0"}, "INCONCLUSIVE", "unestablished", "metric is missing or malformed"),
        ):
            with self.subTest(name=name):
                def fake_sampler(command, env, **_kwargs):
                    self.assertEqual(env["QPX_PROXY_COMPARE_CACHE_ADMISSION_METRICS_PORT"], "19093")
                    log_dir = Path(env["QPX_PROXY_COMPARE_LOG_DIR"])
                    log_dir.mkdir(parents=True)
                    (log_dir / "qpxd-cache.log").write_text("")
                    references = [record(lane, proxy) for proxy in lane["references"]]
                    # A reference's counter must neither invalidate nor rescue the candidate.
                    references[0][metric] = 9 if name == "zero" else 0
                    candidate = {**record(lane, lane["qpx"]), **evidence}
                    write_jsonl(command[-1], [*references, candidate])
                    return SimpleNamespace(returncode=0)

                directory = self.directory / name
                with patch.object(DRIVER.subprocess, "run", side_effect=fake_sampler) as run:
                    result = bounded_measure(lane, False, sampler, directory, mode="shared")
                self.assertEqual((result["status"], run.call_count, exit_code([result])), (status, 1, 0))
                if reason:
                    self.assertIn(reason, result["reasons"][0])
                validation = json.loads(
                    (directory / "attempt-1/competitive/cache-writeback-admission-validation.json").read_text()
                )
                self.assertEqual((validation["status"], validation["rejections"]),
                                 (validation_status, evidence.get(metric) if validation_status != "unestablished" else None))

    def test_competitive_cache_admission_failure_before_records_is_inconclusive(self):
        lane = next(
            lane for lane in objectives("origin")[1]
            if lane["bench"] == "proxy_cache_miss_http1" and lane["qpx"] == "qpxd-cache"
        )
        sampler = fixture_sampler(lane)
        for name, message, status in (
            ("missing-or-malformed", "cache writeback admission rejection metric is missing or malformed", "INCONCLUSIVE"),
            ("startup-rejects", "cache writeback admission rejection metric is nonzero: 1", "INCONCLUSIVE"),
            ("endpoint-unavailable", "qpxd-cache metrics endpoint unavailable during sample-1", "INCONCLUSIVE"),
            ("unrelated-failure", "qpxd-cache produced an invalid benchmark sample", "ERROR"),
        ):
            with self.subTest(name=name):
                def fake_sampler(command, env, stdout, **_kwargs):
                    log_dir = Path(env["QPX_PROXY_COMPARE_LOG_DIR"])
                    log_dir.mkdir(parents=True)
                    (log_dir / "qpxd-cache.log").write_text("")
                    Path(command[-1]).touch()
                    print(message, file=stdout)
                    return SimpleNamespace(returncode=1)

                with patch.object(DRIVER.subprocess, "run", side_effect=fake_sampler) as run:
                    result = bounded_measure(lane, False, sampler, self.directory / name, mode="shared")
                self.assertEqual((result["status"], run.call_count), (status, 1))
                if status == "INCONCLUSIVE":
                    self.assertIn(message, result["reasons"][0])

    def test_competitive_admission_aggregation_uses_every_raw_round(self):
        lane = next(
            lane for lane in objectives("origin")[1]
            if lane["bench"] == "proxy_cache_miss_http1" and lane["qpx"] == "qpxd-cache"
        )
        source = (ROOT / "scripts/perf-audit-proxy-compare.sh").read_text()
        match = re.search(
            r"(?ms)^    def cache_writeback_admission_aggregate\(\$records\):\n(.*?);",
            source,
        )
        self.assertIsNotNone(match, "production jq admission aggregator not found")
        self.assertEqual(source.count("| .cache_writeback_admission_rejections = $admission_rejections"), 1)
        jq_function = "def cache_writeback_admission_aggregate($records):\n" + match.group(1) + ";"

        def aggregate_attempts(values, *, invalid_index=None):
            attempts = []
            for index, value in enumerate(values):
                attempt = {"valid": index != invalid_index}
                if value != "MISSING":
                    attempt["cache_writeback_admission_rejections"] = value
                attempts.append(attempt)
            process = subprocess.run(
                [
                    "jq", "-cn", "--argjson", "attempts", json.dumps(attempts),
                    f"{jq_function}\ncache_writeback_admission_aggregate($attempts)",
                ],
                capture_output=True,
                text=True,
            )
            self.assertEqual(process.returncode, 0, process.stderr)
            return json.loads(process.stdout)

        sampler = fixture_sampler(lane)
        for name, attempts, aggregate, expected_status in (
            ("all-zero", [0, 0, 0], 0, "REPORT_ONLY"),
            ("non-median-rejection", [0, 0, 2], 2, "INCONCLUSIVE"),
            ("missing", [0, "MISSING", 0], None, "INCONCLUSIVE"),
            ("malformed", [0, "0", 0], None, "INCONCLUSIVE"),
            ("invalid-attempt-rejection", [0, 3, 0], 3, "INCONCLUSIVE"),
            ("fractional", [0, 0.5, 0], None, "INCONCLUSIVE"),
            ("negative", [0, -1, 0], None, "INCONCLUSIVE"),
        ):
            with self.subTest(name=name):
                # The 2/3 rejection is outside the performance median; evidence
                # must still survive aggregation. Raw attempts include invalid
                # samples too, so their evidence cannot disappear from $all.
                invalid_index = 1 if name == "invalid-attempt-rejection" else None
                self.assertEqual(aggregate_attempts(attempts, invalid_index=invalid_index), aggregate)

                candidate = record(lane, lane["qpx"])
                candidate["cache_writeback_admission_rejections"] = aggregate
                references = [record(lane, proxy) for proxy in lane["references"]]
                references[0]["cache_writeback_admission_rejections"] = 99

                def fake_sampler(command, env, **_kwargs):
                    log_dir = Path(env["QPX_PROXY_COMPARE_LOG_DIR"])
                    log_dir.mkdir(parents=True)
                    (log_dir / "qpxd-cache.log").write_text("")
                    write_jsonl(command[-1], [*references, candidate])
                    return SimpleNamespace(returncode=0)

                with patch.object(DRIVER.subprocess, "run", side_effect=fake_sampler):
                    result = bounded_measure(
                        lane, False, sampler, self.directory / name, mode="shared"
                    )
                self.assertEqual(result["status"], expected_status)
                self.assertEqual(exit_code([result]), 0)

    def test_cache_admission_metric_record_validation_rejects_bad_candidate_evidence(self):
        sampler = object.__new__(DRIVER.Sampler)
        cases = (({"cache_writeback_admission_rejections": 0}, "zero_rejections_observed"),
                 ({"cache_writeback_admission_rejections": 1}, "rejections_observed"),
                 ({"cache_writeback_admission_rejections": None}, "unestablished"),
                 ({}, "unestablished"))
        for index, (record_data, status) in enumerate(cases):
            directory = self.directory / f"metric-validation-{index}"
            directory.mkdir()
            if status == "zero_rejections_observed":
                sampler._validate_cache_writeback_admission_metric(directory, [record_data])
            elif status == "rejections_observed":
                with self.assertRaisesRegex(DRIVER.InconclusiveCandidate, "1 cache writeback admission rejection"):
                    sampler._validate_cache_writeback_admission_metric(directory, [record_data])
            else:
                with self.assertRaisesRegex(ValueError, "cache writeback admission validity unestablished") as error:
                    sampler._validate_cache_writeback_admission_metric(directory, [record_data])
                self.assertIs(type(error.exception), ValueError)
            result = json.loads((directory / "cache-writeback-admission-validation.json").read_text())
            self.assertEqual(result["status"], status)

    def test_cache_miss_response_errors_are_symmetric_and_fail_closed(self):
        sampler = object.__new__(DRIVER.Sampler)
        failure = json.dumps({
            "level": "WARN",
            "target": "qpxd_cache::store",
            "message": "cache writeback failed",
            "error": "File exists (os error 17)",
        }) + "\n"
        roles = (("current", ValueError), ("previous", DRIVER.InconclusiveReference))
        for role, exception in roles:
            with self.subTest(role=role, writeback_failure=True):
                directory = self.directory / role
                (directory / "logs").mkdir(parents=True)
                (directory / "logs/qpxd-cache.log").write_text(failure)
                # A passing one-URL sentinel cannot override a failed write
                # recorded in the sampler's dedicated cache log.
                (directory / "samples.jsonl").write_text(json.dumps({"cache_writeback_verified": True}) + "\n")
                with self.assertRaisesRegex(exception, "cache writeback failure"):
                    sampler._validate_cache_writeback_log(directory, role)
                validation = json.loads((directory / "cache-writeback-validation.json").read_text())
                self.assertEqual(validation["status"], "writeback_failure_observed")
                self.assertEqual(validation["failure_count"], 1)
                self.assertEqual(validation["response_body_length_failure_count"], 0)

        body_length_errors = (
            ("response body ended before declared content-length was satisfied", "message"),
            ("response body exceeded declared content-length", "error"),
        )
        for role, exception in roles:
            for error, field in body_length_errors:
                with self.subTest(role=role, body_length_error=error):
                    directory = self.directory / f"{role}-{field}"
                    (directory / "logs").mkdir(parents=True)
                    event = {
                        "level": "WARN",
                        "target": "qpxd::http::codec::h1::response",
                        field: error,
                    }
                    (directory / "logs/qpxd-cache.log").write_text(json.dumps(event) + "\n")
                    with self.assertRaisesRegex(exception, "response body length failure"):
                        sampler._validate_cache_writeback_log(directory, role)
                    validation = json.loads((directory / "cache-writeback-validation.json").read_text())
                    self.assertEqual(validation["status"], "response_body_length_failure_observed")
                    self.assertEqual(validation["failure_count"], 0)
                    self.assertEqual(validation["response_body_length_failure_count"], 1)

        clean_dir = self.directory / "clean"
        (clean_dir / "logs").mkdir(parents=True)
        (clean_dir / "logs/qpxd-cache.log").write_text(json.dumps({
            "target": "qpxd_cache::store",
            "message": "origin returned File exists",
        }) + "\n")
        sampler._validate_cache_writeback_log(clean_dir, "current")
        validation = json.loads((clean_dir / "cache-writeback-validation.json").read_text())
        self.assertEqual(validation["status"], "no_cache_miss_response_failure_logged")
        self.assertEqual(validation["failure_count"], 0)
        self.assertEqual(validation["response_body_length_failure_count"], 0)

        for role, exception in roles:
            with self.subTest(role=role, missing=True):
                directory = self.directory / f"missing-{role}"
                directory.mkdir()
                with self.assertRaisesRegex(exception, "validity unestablished"):
                    sampler._validate_cache_writeback_log(directory, role)
                validation = json.loads((directory / "cache-writeback-validation.json").read_text())
                self.assertEqual(validation["status"], "unestablished")
                self.assertIsNone(validation["failure_count"])
                self.assertIsNone(validation["response_body_length_failure_count"])

        malformed_dir = self.directory / "malformed"
        (malformed_dir / "logs").mkdir(parents=True)
        (malformed_dir / "logs/qpxd-cache.log").write_text("not-json\n")
        with self.assertRaisesRegex(ValueError, "validity unestablished"):
            sampler._validate_cache_writeback_log(malformed_dir, "current")
        validation = json.loads((malformed_dir / "cache-writeback-validation.json").read_text())
        self.assertEqual(validation["status"], "unestablished")
        self.assertIn("line 1", validation["detail"])

    def shell(self, script, functions, command, name, prelude=""):
        directory = self.directory / name
        directory.mkdir()
        source = "set -euo pipefail\n" + "\n".join(shell_function(script, f) for f in functions)
        source += f"\nROOT_DIR={shlex.quote(str(ROOT))}\nTMP_DIR={shlex.quote(str(directory))}\n"
        source += '''
OUT_JSON="$TMP_DIR/samples.jsonl"
LOG_DIR="$TMP_DIR"
STATE_DIR="$TMP_DIR"
SAMPLE_ATTEMPTS=1 MIN_VALID_SAMPLES=1 MAX_READ_ERROR_RATE_PPM=1000
THREADS=2 CONCURRENCY=64 CLIENT_THREADS=2 SERVER_WORKERS=4 DURATION_SECONDS=10
MAX_CONCURRENT_STREAMS=100 MULTIPLEX_CONCURRENCY=1 MULTIPLEX_CLIENT_THREADS=1
CALIBRATION_BYTES=16 CALIBRATION_MIN_DURATION_MS=2000 TARGET_DURATION_SECONDS=10
PROFILE_QPXD_SECONDS=0 PROFILE_SECONDS=0 PROFILE_PROXY="" TLS_HOST=localhost
WRK_TIMEOUT=30s BENCH_FILTER="" LAST_TIMED_PROXY="" HOST_HEADER=bench.local
WARMUP_COOLDOWN_SECONDS=0 REPEATED_PROXY_SETTLE_SECONDS=0 CACHE_ADMISSION_METRICS_PORT=""
body_profile() { echo short; }
proxy_selected() { return 0; }
sleep() { :; }
process_tree_cpu_ms() {
  local n=0
  [ ! -f "$TMP_DIR/cpu" ] || n="$(cat "$TMP_DIR/cpu")"
  n=$((n + 100)); echo "$n" >"$TMP_DIR/cpu"; echo "$n"
}
process_tree_status_kb() { echo 100; }
process_tree_fd_count() { echo 10; }
process_tree_scheduler_run_delay_ns() { echo 0; }
process_tree_io_counter() { echo 0; }
monitor_process_tree_rss_peak() { echo "$3" >"$2"; }
monitor_process_tree_fd_peak() { echo "$3" >"$2"; }
peak_growth() { echo 0; }
expect_status_ok() { return 0; }
safe_probe_status() { echo 200; }
compact_feature_rich_access_log() { :; }
settle_feature_rich_log_compaction() { :; }
drain_feature_rich_access_log() { :; }
dump_benchmark_logs() { :; }
'''
        source += prelude + "\n" + command + "\n"
        (directory / "fixture.sh").write_text(source)
        process = subprocess.run(["bash", str(directory / "fixture.sh")], capture_output=True, text=True)
        (directory / "command.log").write_text(process.stdout + process.stderr)
        return process, directory

    def h2_sample(self, proxy, name, malformed=None, clean=False):
        if malformed == "status-overrun":
            requests, started, done, success, failed, errors, status_2xx = (
                5133, 715, 615, 615, 4518, 4518, 707
            )
            duration, rate = "18.97s", "32.42"
        else:
            requests = started = done = 3615
            success, failed, errors = (3615, 0, 0) if clean else (3614, 0, 1)
            status_2xx = success
            duration, rate = "10s", "361.50"
        sample = (f"finished in {duration}, {rate} req/s\n"
                  f"requests: {requests} total, {started} started, {done} done, {success} succeeded, {failed} failed, {errors} errored, 0 timeout\n"
                  f"status codes: {status_2xx} 2xx, 0 3xx, 0 4xx, 0 5xx\n"
                  "time for request: 1ms 3ms 2ms\n")
        if malformed == "timing":
            sample = sample.replace("time for request:", "missing:")
        sample_path = self.directory / (name + ".h2load")
        sample_path.write_text(sample)
        latency_path = self.directory / (name + ".tsv")
        latency_rows = "0\t200\t2000\n" * (done if malformed == "status-overrun" else success)
        if errors and malformed != "status-overrun":
            latency_rows += "0\t0\t3000\n"
        latency_path.write_text(latency_rows)
        if malformed == "latency":
            latency_path.write_text("not-a-latency-row\n")
        prelude = f'''
h2load() {{
  local arg measured=""
  for arg in "$@"; do
    case "$arg" in --log-file=*) measured="${{arg#--log-file=}}" ;; esac
  done
  if [ -n "$measured" ]; then
    cp {shlex.quote(str(latency_path))} "$measured"
    cat {shlex.quote(str(sample_path))}
  else
    printf 'finished in 2s, 2 req/s\nrequests: 4 total, 4 started, 4 done, 4 succeeded, 0 failed, 0 errored, 0 timeout\n'
  fi
}}
'''
        return self.shell("perf-audit-http2-compare.sh", ("parse_h2load", "parse_h2load_calibration", "run_one"),
                          f"run_one {proxy} 1234 99999 99998 4", name, prelude)[0]

    def test_h2_reference_invalid_is_retryable_but_qpx_and_malformed_are_errors(self):
        for proxy in ("nginx", "direct-backend", "qpxd"):
            with self.subTest(proxy=proxy):
                process = self.h2_sample(proxy, proxy)
                self.assertEqual(process.returncode, 1 if proxy == "qpxd" else 75, process.stderr)
        for malformed in ("latency", "timing"):
            process = self.h2_sample("nginx", malformed, malformed=malformed)
            self.assertEqual(process.returncode, 1, process.stderr)
        process = self.h2_sample("qpxd", "status-overrun", malformed="status-overrun")
        self.assertEqual(process.returncode, 1, process.stderr)
        self.assertIn("h2load 2xx status count 707 exceeds completed request count 615", process.stderr)
        process = self.h2_sample("nginx", "clean", clean=True)
        self.assertEqual(process.returncode, 0, process.stderr)

    def proxy_sample(self, proxy, name, read_errors=18, changes=None, cache_header="", cache_result="", admission_metric=None,
                     requested_attempts=1, requested_min=1, request_target="/bench-4", request_host="bench.local",
                     retry_invalid_reference_samples=False, bench="proxy_cache_miss_http1"):
        metrics = dict(qpx_complete_requests=9302, qpx_summary_requests=9302, qpx_non_2xx_responses=0,
                       qpx_bad_length_responses=0, qpx_rejection_diagnostic_selection=None, qpx_selected_rejected_response_status=None,
                       qpx_selected_rejected_response_bytes=None, qpx_selected_rejected_response_request=None,
                       qpx_selected_rejected_response_content_type=None, qpx_cache_result_errors=0, qpx_requests_per_sec=930.2,
                       qpx_transfer_kbytes_per_sec=100, qpx_latency_p50_ms=1, qpx_latency_p90_ms=1,
                       qpx_latency_p95_ms=1, qpx_latency_p99_ms=1, qpx_latency_p999_ms=1)
        if not isinstance(changes, (list, tuple)):
            metrics.update(changes or {})
        read_error_rounds = list(read_errors) if isinstance(read_errors, (list, tuple)) else [read_errors]
        sample_paths = []
        for index, round_read_errors in enumerate(read_error_rounds):
            sample_metrics = dict(metrics)
            if isinstance(changes, (list, tuple)) and index < len(changes):
                sample_metrics.update(changes[index] or {})
            sample_path = self.directory / f"{name}-{index + 1}.wrk"
            sample_path.write_text(
                f"Latency 1.00ms 1ms 1ms\nSocket errors: connect 0, read {round_read_errors}, write 0, timeout 0\n"
                + "".join(f"{key} {value}\n" for key, value in sample_metrics.items() if value is not None)
            )
            sample_paths.append(sample_path)
        wrk_cases = "".join(
            f"    {2 * index}) cat {shlex.quote(str(sample_path))} ;;\n"
            for index, sample_path in enumerate(sample_paths, start=1)
        )
        prelude = (
            f"REQUESTED_SAMPLE_ATTEMPTS={requested_attempts}\n"
            f"REQUESTED_MIN_VALID_SAMPLES={requested_min}\n"
            f"RETRY_INVALID_REFERENCE_SAMPLES={'true' if retry_invalid_reference_samples else 'false'}\n"
            "WRK_CALLS=0\n"
            "wrk() {\n"
            "  WRK_CALLS=$((WRK_CALLS + 1))\n"
            "  case \"$WRK_CALLS\" in\n"
            + wrk_cases
            + "    *) : ;;\n  esac\n}\nexpect_cache_hit() { :; }\n"
        )
        if admission_metric is not None:
            prelude += (
                "CACHE_ADMISSION_METRICS_PORT=19093\n"
                "curl() {\n"
                "  local output=\"\"\n"
                "  while [ \"$#\" -gt 0 ]; do\n"
                "    if [ \"$1\" = -o ]; then output=\"$2\"; shift 2; else shift; fi\n"
                "  done\n"
                f"  printf '%s\\n' {shlex.quote(admission_metric)} >\"$output\"\n"
                "}\n"
            )
        command = "\n".join(
            f"CURRENT_SAMPLE_ROUND={round_number}; run_one {bench} {proxy} 1234 reverse {shlex.quote(request_target)} {shlex.quote(request_host)} 4 99999 {shlex.quote(cache_header)} {shlex.quote(cache_result)}"
            for round_number in range(1, len(sample_paths) + 1)
        )
        return self.shell("perf-audit-proxy-compare.sh", ("extract_metric", "parse_cache_admission_metric", "require_cache_admission_metric_zero", "fetch_cache_admission_metrics_file", "scrape_cache_admission_metric", "scrape_cache_admission_metric_zero", "read_error_rate_allowed", "retryable_reference_sample_can_meet_minimum", "json_number_or_null", "run_one"),
                          command, name, prelude)

    def test_proxy_reference_read_overrun_is_retryable_not_qpx_or_wrong_response(self):
        for proxy in ("apache", "nginx", "qpxd", "qpxd-cache"):
            process, _ = self.proxy_sample(proxy, proxy)
            self.assertEqual(process.returncode, 1 if proxy.startswith("qpxd") else 75, process.stderr)
        for key, value in (("qpx_bad_length_responses", 1), ("qpx_cache_result_errors", 1), ("qpx_non_2xx_responses", 1),
                           ("qpx_complete_requests", 9301), ("qpx_requests_per_sec", "NaN"),
                           ("qpx_bad_length_responses", None), ("qpx_summary_requests", "bad")):
            name = f"{key}-{value}"
            process, _ = self.proxy_sample("apache", name, changes={key: value})
            self.assertEqual(process.returncode, 1, process.stderr)
        process, _ = self.proxy_sample(
            "apache", "bad-length-diagnostics", read_errors=0,
            changes={"qpx_bad_length_responses": 1, "qpx_selected_rejected_response_status": 200,
                     "qpx_selected_rejected_response_bytes": 0,
                     "qpx_selected_rejected_response_request": "GET@bench.local/bench-4",
                     "qpx_selected_rejected_response_content_type": "text/plain",
                     "qpx_rejection_diagnostic_selection": "monotonic_clock_earliest"}
        )
        self.assertEqual(process.returncode, 1, process.stderr)
        self.assertIn("qpx_selected_rejected_response_status 200", process.stderr)
        self.assertIn("qpx_selected_rejected_response_bytes 0", process.stderr)
        self.assertIn("qpx_selected_rejected_response_request GET@bench.local/bench-4", process.stderr)
        self.assertIn("qpx_selected_rejected_response_content_type text/plain", process.stderr)
        self.assertIn("qpx_rejection_diagnostic_selection monotonic_clock_earliest", process.stderr)
        # Keep the existing 1000ppm ceiling: 9/9302 allowed, 10/9302 invalid.
        for read_errors, expected in ((9, 0), (10, 75)):
            process, _ = self.proxy_sample("apache", str(read_errors), read_errors=read_errors)
            self.assertEqual(process.returncode, expected, process.stderr)

    def test_proxy_reference_read_overrun_discards_only_a_round_when_minimum_remains_reachable(self):
        process, directory = self.proxy_sample(
            "apache", "retryable-rounds", read_errors=[10, 0, 0],
            requested_attempts=3, requested_min=2,
        )
        self.assertEqual(process.returncode, 0, process.stderr)
        self.assertIn("reference read-error overrun discarded", process.stderr)
        records = [json.loads(line) for line in (directory / "samples.jsonl").read_text().splitlines()]
        self.assertEqual(len(records), 2)
        self.assertTrue(all(record["valid"] for record in records))

    def test_proxy_reference_read_overrun_fails_when_minimum_is_unreachable(self):
        process, directory = self.proxy_sample(
            "apache", "insufficient-rounds", read_errors=[10, 0, 10],
            requested_attempts=3, requested_min=2,
        )
        self.assertEqual(process.returncode, 75, process.stderr)
        self.assertIn("too few rounds to meet the valid-sample minimum", process.stderr)
        records = [json.loads(line) for line in (directory / "samples.jsonl").read_text().splitlines()]
        self.assertEqual(len(records), 1)
        self.assertTrue(records[0]["valid"])

    def test_netem_reference_response_errors_are_bounded_and_qpx_stays_strict(self):
        wrapper = (ROOT / "scripts/perf-audit-netem-compare.sh").read_text()
        self.assertIn("QPX_PROXY_COMPARE_RETRY_INVALID_REFERENCE_SAMPLES=true", wrapper)
        invalid_response = {"qpx_non_2xx_responses": 1, "qpx_bad_length_responses": 1}
        process, directory = self.proxy_sample(
            "lighttpd", "netem-reference-response-retry", read_errors=[0, 0, 0],
            changes=[invalid_response, {}, {}], requested_attempts=3, requested_min=2,
            retry_invalid_reference_samples=True, bench="proxy_compare_http1_reverse",
        )
        self.assertEqual(process.returncode, 0, process.stderr)
        self.assertIn("netem reference response-error sample discarded", process.stderr)
        records = [json.loads(line) for line in (directory / "samples.jsonl").read_text().splitlines()]
        self.assertEqual(len(records), 2)
        self.assertTrue(all(record["valid"] for record in records))

        process, _ = self.proxy_sample(
            "lighttpd", "netem-reference-insufficient-rounds", read_errors=[0, 0, 0],
            changes=[invalid_response, invalid_response, {}], requested_attempts=3, requested_min=2,
            retry_invalid_reference_samples=True, bench="proxy_compare_http1_reverse",
        )
        self.assertEqual(process.returncode, 75, process.stderr)
        self.assertIn("too few rounds to meet the valid-sample minimum", process.stderr)

        process, _ = self.proxy_sample(
            "qpxd", "netem-qpx-remains-strict", read_errors=[0, 0, 0],
            changes=[invalid_response, {}, {}], requested_attempts=3, requested_min=2,
            retry_invalid_reference_samples=True, bench="proxy_compare_http1_reverse",
        )
        self.assertEqual(process.returncode, 1, process.stderr)

    def test_proxy_cache_miss_candidate_scrape_is_recorded_and_rejects_bad_metrics(self):
        for index, (content, expected, rejection_count, detail) in enumerate((
            ("qpx_cache_writeback_admission_rejections_total 0\n", 0, 0, None),
            ("qpx_cache_writeback_admission_rejections_total 96772\n", 0, 96772, None),
            ("other_metric 0\n", 1, None, "missing or malformed"),
            ("qpx_cache_writeback_admission_rejections_total broken\n", 1, None, "missing or malformed"),
        )):
            process, directory = self.proxy_sample(
                "qpxd-cache", f"admission-{index}", read_errors=0,
                cache_header="cache-status", cache_result="miss", admission_metric=content,
            )
            self.assertEqual(process.returncode, expected, process.stderr)
            if detail:
                self.assertIn(detail, process.stderr)
            else:
                record_value = json.loads((directory / "samples.jsonl").read_text())
                self.assertEqual(record_value["cache_writeback_admission_rejections"], rejection_count)

    def test_qpx_cache_hit_probe_accepts_both_header_generations(self):
        for index, (proxy, header, expected) in enumerate((
                ("qpxd-cache", "Cache-Status: qpx; hit; ttl=60", 0),
                ("qpxd-cache", "X-Qpx-Cache: HIT", 0),
                ("qpxd-feature-rich", "x-qpx-cache: hit", 0),
                ("qpxd-cache", "X-Qpx-Cache: MISS", 1),
                ("qpxd-cache", "Cache-Status: qpx; fwd=uri-miss", 1),
                ("qpxd-cache", "X-Qpx-Cache: HITISH", 1),
                ("nginx-cache", "X-Qpx-Cache: HIT", 1),
                ("nginx-cache", "X-Cache-Status: HIT", 0))):
            prelude = f'''
curl() {{
  while [ "$1" != -D ]; do shift; done
  printf '%s\\r\\n' {shlex.quote(header)} >"$2"
}}
'''
            process, _ = self.shell("perf-audit-proxy-compare.sh", ("expect_cache_hit",),
                                    f"expect_cache_hit {proxy} 1234 '^x-cache-status:.*hit' /bench-4", str(index), prelude)
            self.assertEqual(process.returncode, expected, process.stderr)

    def test_cache_miss_lua_validates_both_headers_and_body(self):
        # wrk embeds LuaJIT. Exercise the actual generated Lua, not a Python
        # imitation; loading its library avoids starting a load generator.
        library = ctypes.util.find_library("luajit-5.1")
        if not library:
            self.skipTest("LuaJIT library (provided by wrk) is not installed")
        lua = ctypes.CDLL(library)
        lua.luaL_newstate.restype = ctypes.c_void_p
        lua.luaL_openlibs.argtypes = [ctypes.c_void_p]
        lua.luaL_loadstring.argtypes = [ctypes.c_void_p, ctypes.c_char_p]
        lua.lua_pcall.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_int, ctypes.c_int]
        lua.lua_tolstring.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p]
        lua.lua_tolstring.restype = ctypes.c_char_p
        lua.lua_close.argtypes = [ctypes.c_void_p]
        process, directory = self.proxy_sample(
            "qpxd-cache", "lua", read_errors=0, cache_header="cache-status", cache_result="miss",
            request_target="/bench-4?token=SECRET",
        )
        self.assertEqual(process.returncode, 0, process.stderr)
        generated = next(directory.glob("*.lua")).read_text()
        tests = '''
local real_monotonic_time = qpx_monotonic_time
local monotonic_calls = 0
qpx_monotonic_time = function()
  monotonic_calls = monotonic_calls + 1
  return real_monotonic_time()
end
local function check(headers, body, status, errors, lengths, non200)
  init({})
  response(status, headers, body)
  assert(cache_result_errors == errors, "cache result")
  assert(bad_length == lengths, "body length")
  assert(non_200 == non200, "HTTP status")
end
check({["Cache-Status"]="qpx; fwd=uri-miss"}, "abcd", 200, 0, 0, 0)
assert(monotonic_calls == 0, "valid response does not read the monotonic clock")
check({["X-Qpx-Cache"]="MISS"}, "abcd", 200, 0, 0, 0)
check({["x-qpx-cache"]=" miss "}, "abcd", 200, 0, 0, 0)
check({["X-Qpx-Cache"]="HIT"}, "abcd", 200, 1, 0, 0)
check({["X-Qpx-Cache"]="MISSISH"}, "abcd", 200, 1, 0, 0)
check({}, "abcd", 200, 1, 0, 0)
check({["X-Qpx-Cache"]="MISS"}, "bad-body", 200, 0, 1, 0)
assert(worker_first_rejected_status == 200, "first rejected status")
assert(worker_first_rejected_bytes == 8, "first rejected body bytes")
check({["X-Qpx-Cache"]="MISS"}, "abcd", 500, 0, 0, 1)

local captured = {}
io.write = function(...)
  for index = 1, select("#", ...) do
    captured[#captured + 1] = tostring(select(index, ...))
  end
end
local worker = {values = {}}
function worker:set(key, value) self.values[key] = value end
function worker:get(key)
  if self.values[key] ~= nil then return self.values[key] end
  return _G[key]
end
setup(worker)
local latency = {percentile = function(_, _) return 1 end}
monotonic_calls = 0
init({})
response(200, {["X-Qpx-Cache"]="MISS"}, "abcd")
assert(monotonic_calls == 0, "success path avoids clock reads")
done({duration = 1000000, requests = 1, bytes = 4}, latency, {})
local valid_output = table.concat(captured)
assert(not string.find(valid_output, "qpx_selected_rejected_response", 1, true), "valid response has no rejection diagnostic")
assert(not string.find(valid_output, "qpx_rejection_diagnostic_selection", 1, true), "valid response has no selection label")

captured = {}
init({})
response(500, {["Content-Type"]="text/html; charset=utf-8", ["Set-Cookie"]="sid=COOKIE-SECRET"}, "BODY-SECRET")
done({duration = 1000000, requests = 1, bytes = 11}, latency, {})
local invalid_output = table.concat(captured)
assert(
  string.find(invalid_output, "qpx_selected_rejected_response_status 500", 1, true),
  "rejected response status"
)
assert(
  string.find(invalid_output, "qpx_selected_rejected_response_bytes 11", 1, true),
  "rejected response length"
)
assert(
  string.find(invalid_output, "qpx_selected_rejected_response_request GET@bench.local/bench-4", 1, true),
  "sanitized fixture identity"
)
assert(
  string.find(invalid_output, "qpx_selected_rejected_response_content_type text/html", 1, true),
  "allowlisted content type"
)
assert(
  string.find(invalid_output, "qpx_rejection_diagnostic_selection monotonic_clock_earliest", 1, true),
  "monotonic selection policy is explicit"
)

-- The second-registered worker rejects at t=10; the first-registered worker
-- rejects later at t=20. Only one timestamp is recorded for each worker.
worker.values.worker_first_rejected_bytes = -2
local mock_times = {{100, 10}, {100, 20}}
local mock_time_index = 1
qpx_monotonic_time = function()
  local timestamp = mock_times[mock_time_index]
  mock_time_index = mock_time_index + 1
  return timestamp[1], timestamp[2]
end
local function new_worker()
  local thread = {values = {worker_first_rejected_bytes = -2}}
  function thread:set(key, value) self.values[key] = value end
  function thread:get(key) return self.values[key] end
  return thread
end
local function capture_worker(thread)
  for _, key in ipairs({
    "responses", "non_200", "bad_length", "cache_result_errors",
    "worker_first_rejected_status", "worker_first_rejected_bytes",
    "worker_first_rejected_request", "worker_first_rejected_content_type",
    "worker_first_rejected_seconds", "worker_first_rejected_nanoseconds",
  }) do
    thread.values[key] = _G[key]
  end
end
local registered_first = new_worker()
local registered_second = new_worker()
setup(registered_first)
setup(registered_second)
init({})
response(503, {["Content-Type"]="text/plain"}, "abcd")
capture_worker(registered_second)
init({})
response(500, {["Content-Type"]="text/html"}, "abcd")
capture_worker(registered_first)
assert(registered_second.values.worker_first_rejected_nanoseconds < registered_first.values.worker_first_rejected_nanoseconds,
       "fixture reverses rejection and registration order")
captured = {}
done({duration = 1000000, requests = 2, bytes = 22}, latency, {})
local selected_output = table.concat(captured)
assert(string.find(selected_output, "qpx_selected_rejected_response_status 503", 1, true), "earliest registered-later rejection selected")
assert(string.find(selected_output, "qpx_selected_rejected_response_content_type text/plain", 1, true), "earliest worker metadata")
assert(string.find(selected_output, "qpx_rejection_diagnostic_selection monotonic_clock_earliest", 1, true), "monotonic selection order emitted")
assert(not string.find(selected_output, "qpx_first_rejected_response", 1, true), "no misleading field name")
assert(not string.find(selected_output, "qpx_selected_rejected_response_content_type text/html", 1, true), "later rejection not selected")

local untimed_worker = new_worker()
setup(untimed_worker)
qpx_monotonic_time = function() return nil, nil end
init({})
response(502, {["Content-Type"]="text/plain"}, "abcd")
capture_worker(untimed_worker)
captured = {}
done({duration = 1000000, requests = 3, bytes = 33}, latency, {})
local fallback_output = table.concat(captured)
assert(string.find(fallback_output, "qpx_rejection_diagnostic_selection worker_registration_order", 1, true), "clock failure is labeled as registration-order selection")
assert(string.find(fallback_output, "qpx_selected_rejected_response_status 500", 1, true), "clock failure uses deterministic fallback")
assert(not string.find(invalid_output, "token=SECRET", 1, true), "query data omitted")
assert(not string.find(invalid_output, "COOKIE-SECRET", 1, true), "cookie omitted")
assert(not string.find(invalid_output, "BODY-SECRET", 1, true), "body omitted")
'''
        state = lua.luaL_newstate()
        try:
            lua.luaL_openlibs(state)
            code = (generated + tests).encode()
            status = lua.luaL_loadstring(state, code) or lua.lua_pcall(state, 0, 0, 0)
            message = lua.lua_tolstring(state, -1, None) if status else b""
            self.assertEqual(status, 0, message)
        finally:
            lua.lua_close(state)

    def test_streaming_warmed_smaps_helper_sums_categories_and_omits_paths(self):
        from unittest.mock import patch
        import streaming_smaps as smaps
        exe = "/opt/qpxd-test/bin/qpxd"
        fixture = (
            "55a1b2c00000-55a1b2c01000 r--p 00000000 08:01 11 " + exe + "\n"
            "Rss:                  10 kB\n"
            "Private_Clean:         6 kB\n"
            "Private_Dirty:         2 kB\n"
            "Shared_Clean:          1 kB\n"
            "Shared_Dirty:          0 kB\n"
            "Anonymous:             1 kB\n"
            "55a1b2c01000-55a1b2c02000 rw-p 00000000 08:01 12 " + exe + " (deleted)\n"
            "Rss:                   4 kB\n"
            "Private_Clean:         1 kB\n"
            "Private_Dirty:         3 kB\n"
            "Shared_Clean:          0 kB\n"
            "Shared_Dirty:          0 kB\n"
            "Anonymous:             3 kB\n"
            "55a1b2c02000-55a1b2c03000 r-xp 00002000 08:01 11 " + exe + "\nRss: 8 kB\n"
            "7f0000000000-7f0000001000 r--p 00000000 08:01 13 /usr/lib/libother.so\n"
            "Rss:                  20 kB\n"
            "Private_Clean:        10 kB\n"
            "Private_Dirty:         0 kB\n"
            "Shared_Clean:          8 kB\n"
            "Shared_Dirty:          2 kB\n"
            "Anonymous:             0 kB\n"
            "7f0000001000-7f0000002000 rw-p 00000000 00:00 0 [heap]\n"
            "Rss:                   5 kB\n"
            "Private_Clean:         0 kB\n"
            "Private_Dirty:         5 kB\n"
            "Shared_Clean:          0 kB\n"
            "Shared_Dirty:          0 kB\n"
            "Anonymous:             5 kB\n"
        )
        summary = smaps.summarize_smaps(fixture, exe)
        qpxd = summary["categories"]["qpxd_executable"]
        self.assertEqual(qpxd["mappings"], 3)
        self.assertEqual(qpxd["rss_kb"], 22)
        self.assertEqual(qpxd["private_clean_kb"], 7)
        self.assertEqual(qpxd["private_dirty_kb"], 5)
        self.assertEqual(qpxd["anonymous_kb"], 4)
        other = summary["categories"]["other_file_backed"]
        self.assertEqual((other["mappings"], other["rss_kb"]), (1, 20))
        anon = summary["categories"]["anonymous_special"]
        self.assertEqual((anon["mappings"], anon["rss_kb"]), (1, 5))
        self.assertEqual(summary["totals"]["rss_kb"], 47)
        self.assertEqual(summary["totals"]["mappings"], 5)
        self.assertEqual(smaps.categorize("memfd:qpxd-jit", exe), "other_file_backed")
        self.assertEqual(smaps.categorize("memfd:qpxd-jit (deleted)", exe), "other_file_backed")
        self.assertEqual(smaps.categorize(exe, exe + " (deleted)"), "qpxd_executable")
        self.assertEqual(
            smaps.categorize(exe + " (deleted)", exe + " (deleted)"), "qpxd_executable"
        )
        deleted_exe_summary = smaps.summarize_smaps(fixture, exe + " (deleted)")
        self.assertEqual(deleted_exe_summary["categories"]["qpxd_executable"]["mappings"], 3)
        self.assertEqual(deleted_exe_summary["categories"]["qpxd_executable"]["rss_kb"], 22)
        smaps_file = self.directory / "smaps.fixture"
        smaps_file.write_text(fixture)
        out_path = self.directory / "warmed-smaps.json"
        process = subprocess.run(
            [sys.executable, str(ROOT / "scripts/lib/streaming_smaps.py"),
             "99999", str(out_path),
             "--smaps-file", str(smaps_file), "--exe-target", exe],
            capture_output=True, text=True,
        )
        self.assertEqual(process.returncode, 0, process.stderr)
        text = out_path.read_text()
        record = json.loads(text)
        self.assertEqual(record["schema"], "streaming-warmed-smaps-v1")
        self.assertEqual(record["totals"]["rss_kb"], 47)
        self.assertEqual(record["qpxd_executable_rss_kb"], {"code": 8, "writable": 4, "read_only": 10})
        self.assertNotIn("fd_counts", record)
        self.assertNotIn("observer_pipe_matches", record)
        for leaked in (exe, "/usr/lib/libother.so", "[heap]", "(deleted)"):
            self.assertNotIn(leaked, text)
        self.assertNotIn("/opt/", text)

        targets = ["pipe:[123]", "socket:[456]", "pipe:[789]", "anon_inode:[eventpoll]",
                   "anon_inode:[eventfd]", "anon_inode:inotify", exe, "anon_inode:private",
                   "pipe:[456]", "pipe:[987]"]
        links = {str(self.directory / str(i)): target for i, target in enumerate(targets, 2)}
        links.update({"/proc/self/fd/2": "pipe:[123]", "/proc/self/fd/4": "pipe:[789]",
                      "/proc/self/fd/10": "pipe:[987]"})

        def readlink(path):
            if path not in links:
                raise FileNotFoundError
            return links[path]

        with patch.object(smaps.os, "listdir", return_value=[str(i) for i in range(2, 13)]), \
                patch.object(smaps.os, "readlink", side_effect=readlink) as link:
            self.assertEqual(smaps.descriptor_summary(self.directory), {
                "fd_counts": {"stdio": 1, "socket": 1, "pipe": 3, "eventpoll": 1,
                              "eventfd": 1, "inotify": 1, "other": 2},
                "observer_pipe_matches": 1,
            })
            link.side_effect = PermissionError
            with self.assertRaises(PermissionError):
                smaps.descriptor_summary(self.directory)

    def test_streaming_warmed_smaps_opt_in_scope_and_capture(self):
        functions = "\n".join(
            shell_function("perf-audit-streaming-compare.sh", name)
            for name in ("warmed_smaps_enabled", "require_warmed_smaps_scope",
                         "warm_qpxd_pair_fast", "capture_warmed_smaps")
        )
        cases = (
            ({}, 0),
            ({"QPX_STREAMING_COMPARE_WARMED_SMAPS": "0"}, 0),
            ({"QPX_STREAMING_COMPARE_WARMED_SMAPS": "1", "PAIR_ONLY_MODE": "slow",
              "REQUESTED_SAMPLE_ATTEMPTS": "1", "FAST_TRANSFERS": "1"}, 0),
            ({"QPX_STREAMING_COMPARE_WARMED_SMAPS": "1", "PAIR_ONLY_MODE": "fast",
              "REQUESTED_SAMPLE_ATTEMPTS": "1", "FAST_TRANSFERS": "1"}, 1),
            ({"QPX_STREAMING_COMPARE_WARMED_SMAPS": "1", "PAIR_ONLY_MODE": "slow",
              "REQUESTED_SAMPLE_ATTEMPTS": "2", "FAST_TRANSFERS": "1"}, 1),
            ({"QPX_STREAMING_COMPARE_WARMED_SMAPS": "1", "PAIR_ONLY_MODE": "slow",
              "REQUESTED_SAMPLE_ATTEMPTS": "1", "FAST_TRANSFERS": "8"}, 1),
            ({"QPX_STREAMING_COMPARE_WARMED_SMAPS": "1", "PAIR_ONLY_MODE": "",
              "REQUESTED_SAMPLE_ATTEMPTS": "1", "FAST_TRANSFERS": "1"}, 1),
        )
        for index, (env, expected) in enumerate(cases):
            with self.subTest(index=index, env=env):
                exports = "\n".join(
                    f"{key}={shlex.quote(value)}; export {key}" for key, value in env.items()
                )
                script = ("set -euo pipefail\nPAIR_ONLY_MODE=${PAIR_ONLY_MODE:-}\n"
                          "REQUESTED_SAMPLE_ATTEMPTS=${REQUESTED_SAMPLE_ATTEMPTS:-1}\n"
                          "FAST_TRANSFERS=${FAST_TRANSFERS:-8}\n" + functions
                          + "\nrequire_warmed_smaps_scope\n")
                if exports:
                    script = "set -euo pipefail\n" + exports + "\nPAIR_ONLY_MODE=${PAIR_ONLY_MODE:-}\n" \
                        "REQUESTED_SAMPLE_ATTEMPTS=${REQUESTED_SAMPLE_ATTEMPTS:-1}\n" \
                        "FAST_TRANSFERS=${FAST_TRANSFERS:-8}\n" + functions + "\nrequire_warmed_smaps_scope\n"
                process = subprocess.run(["bash", "-c", script], capture_output=True, text=True)
                self.assertEqual(process.returncode, expected, process.stderr)
        directory = self.directory / "warmed-capture"
        directory.mkdir()
        smaps_file = directory / "smaps.fixture"
        smaps_file.write_text(
            "55a1-55a2 r--p 00000000 08:01 11 /opt/qpxd-test/bin/qpxd\n"
            "Rss:                  10 kB\n"
            "Private_Clean:         6 kB\n"
            "Private_Dirty:         2 kB\n"
            "Shared_Clean:          1 kB\n"
            "Shared_Dirty:          0 kB\n"
            "Anonymous:             1 kB\n"
        )
        script = (
            "set -euo pipefail\n" + functions
            + f"\nROOT_DIR={shlex.quote(str(ROOT))}\nLOG_DIR={shlex.quote(str(directory))}\n"
            + "QPX_PORT=18381 PREVIOUS_PORT=18385\n"
            + "run_client() { echo \"$@\" >>\"$LOG_DIR/warm-calls.log\"; echo '{}'; }\n"
            + "QPXD_PID=$$\n"
            + "python3() { command python3 \"$@\" --smaps-file "
            + shlex.quote(str(smaps_file)) + " --exe-target /opt/qpxd-test/bin/qpxd; }\n"
            + "export -f python3 2>/dev/null || true\n"
            + "warm_qpxd_pair_fast\n"
            + "capture_warmed_smaps\n"
        )
        process = subprocess.run(["bash", "-c", script], capture_output=True, text=True)
        self.assertEqual(process.returncode, 0, process.stderr)
        calls = (directory / "warm-calls.log").read_text().splitlines()
        self.assertEqual(len(calls), 2)
        self.assertIn("fast", calls[0])
        self.assertIn("fast", calls[1])
        text = (directory / "streaming.qpxd.warmed-smaps.json").read_text()
        record = json.loads(text)
        self.assertEqual(record["categories"]["qpxd_executable"]["rss_kb"], 10)
        self.assertEqual(record["totals"]["rss_kb"], 10)
        self.assertNotIn("/opt/", text)

    def test_h2_shared_config_omits_unexpressible_runtime_key(self):
        prelude = '''
QPXD_TLS_FORMAT=pem QPX_PORT=1234 BACKEND_PORT=1235
QPXD_BIN=true
register_pid() { :; }
wait_https() { wait "$3"; }
'''
        process, directory = self.shell("perf-audit-http2-compare.sh", ("start_qpxd_h2",),
                                        "start_qpxd_h2", "config", prelude)
        self.assertEqual(process.returncode, 0, process.stderr)
        config = (directory / "qpxd-h2.yaml").read_text()
        self.assertNotIn("upstream_max_idle_connections_per_origin", config)
        self.assertIn("upstream_proxy_max_concurrent_per_endpoint: 2048", config)


if __name__ == "__main__":
    if ARTIFACTS.exists():
        shutil.rmtree(ARTIFACTS)
    ARTIFACTS.mkdir(parents=True)
    print(f"Fixture artifacts: {ARTIFACTS.relative_to(ROOT)}", flush=True)
    unittest.main(verbosity=2)
