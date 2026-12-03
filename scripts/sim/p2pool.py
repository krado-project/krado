#!/usr/bin/env python3
"""Stationary P2Pool Monte Carlo model (design 12.2; spec 06 6.12 / 07 7.12).

This is a research simulation, not a consensus implementation or a Tor benchmark.
Share discovery is Poisson at fixed difficulty. A share is delivered to every other
miner after one configured effective delay. Main blocks propagate instantaneously;
every pool main-block candidate is accepted. Retargeting, heterogeneous links, main
orphans, withholding, RPC/Stratum delays and cryptographic work are not modelled.

The integer payout calculation is the project's independently written Python
reference. Simulated identifiers are random ordering labels, not encoded keys or
proof-of-work hashes. PRNG substreams are reproducible, not cryptographic.
"""

from __future__ import annotations

import argparse
from bisect import bisect_right
from collections import Counter, deque
from concurrent.futures import ProcessPoolExecutor
from contextlib import ExitStack
from dataclasses import dataclass, field
from fractions import Fraction
from functools import cached_property
import hashlib
import importlib.util
import itertools
import json
import math
from pathlib import Path
import platform
import random
import signal
import statistics
import subprocess
import sys
import time


ROOT = Path(__file__).resolve().parents[2]
REFERENCE = ROOT / "refimpl/independent/p2pool_ref.py"
spec = importlib.util.spec_from_file_location("p2pool_math_reference", REFERENCE)
assert spec is not None and spec.loader is not None
ref = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ref)

NS = 1_000_000_000
DAY = 86_400
MAIN_INTERVAL = 120
# Divisible by all denominators of the documented 1%, 5%, 50% / 10,20,30,60s grid.
DEFAULT_MAIN_DIFFICULTY = 120_000_000_000
POLICIES = ("fixed", "window", "share")


def digest_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def random_stream(seed: int, tag: str, distribution: str, share_seconds: int) -> random.Random:
    material = f"krado-p2pool-model-v1/{seed}/{tag}/{distribution}/{share_seconds}".encode()
    return random.Random(int.from_bytes(hashlib.sha256(material).digest(), "big"))


def weights_for(name: str) -> tuple[int, ...]:
    if name == "equal100":
        return (1,) * 100
    if name == "whale50":
        return (100,) + (1,) * 100  # 50% whale, 100 miners of 0.5% each.
    raise ValueError(f"unknown distribution: {name}")


@dataclass(frozen=True)
class Config:
    share_seconds: int = ref.MAIN.t_s
    latency_ms: int = 1_000
    pool_fraction: Fraction = Fraction(1, 20)
    distribution: str = "equal100"
    days: Fraction = Fraction(30)
    w_max: int = ref.MAIN.w_max
    k: int = ref.MAIN.k
    uncle_depth: int = ref.MAIN.uncle_depth
    max_uncles: int = ref.MAIN.max_uncles
    uncle_penalty: int = ref.MAIN.uncle_penalty
    q: int = ref.MAIN.q
    main_difficulty: int = DEFAULT_MAIN_DIFFICULTY
    reward_atoms: int = 600_000_000_000  # Fixed 0.6 XKD example; no fee/emission model.
    miners: tuple[int, ...] = ()  # Small profiles are used only by --self-test.

    def __post_init__(self) -> None:
        if not 0 < self.pool_fraction <= 1 or not 0 < self.days <= 366:
            raise ValueError("fraction must be in (0,1], days in (0,366]")
        if self.share_seconds <= 0 or self.latency_ms < 0 or self.w_max < 1:
            raise ValueError("invalid interval, latency or window cap")
        if not 0 < self.main_difficulty <= 1 << 256:
            raise ValueError("main difficulty must be in [1,2^256]")
        if self.nominal_difficulty > (1 << 128) - 1:
            raise ValueError("share-difficulty saturation is outside this stationary grid")
        if self.difficulty > self.main_difficulty:
            raise ValueError("unsupported regime: D_share > D_main; some main blocks are not shares, so the thinning model does not apply")
        if self.reward_atoms < self.q * ref.MIN_COINBASE_OUTPUT:
            raise ValueError("model grid requires Q_eff = Q")

    @cached_property
    def nominal_difficulty(self) -> int:
        f = self.pool_fraction
        return self.main_difficulty * f.numerator * self.share_seconds // (MAIN_INTERVAL * f.denominator)

    @cached_property
    def difficulty(self) -> int:
        return max(ref.MAIN.min_share_difficulty, self.nominal_difficulty)

    @cached_property
    def effective_share_seconds(self) -> Fraction:
        # H = D_main / 120 and the pool owns f*H. The floor can slow discovery below
        # the target interval; arithmetic stays rational until exponential sampling.
        return Fraction(self.difficulty * MAIN_INTERVAL, 1) / (self.pool_fraction * self.main_difficulty)

    @cached_property
    def limit(self) -> int:
        return self.k * self.main_difficulty

    @cached_property
    def max_window_share_count(self) -> int:
        # Each main-chain share contributes at least D; accepted uncles only shorten it.
        return min(self.w_max, (self.limit + self.difficulty - 1) // self.difficulty)

    @cached_property
    def duration_ns(self) -> int:
        return self.days.numerator * DAY * NS // self.days.denominator

    @cached_property
    def miner_weights(self) -> tuple[int, ...]:
        return self.miners or weights_for(self.distribution)

    def public(self) -> dict:
        return {
            "share_seconds": self.share_seconds, "latency_ms": self.latency_ms,
            "pool_fraction": str(self.pool_fraction),
            "distribution": "custom" if self.miners else self.distribution,
            "random_stream_profile_tag": self.distribution,
            "days": str(self.days), "miner_weights": list(self.miner_weights),
            "nominal_share_difficulty_floor": self.nominal_difficulty,
            "minimum_share_difficulty": ref.MAIN.min_share_difficulty,
            "minimum_share_difficulty_binding": self.nominal_difficulty < ref.MAIN.min_share_difficulty,
            "effective_share_seconds": str(self.effective_share_seconds),
            "share_difficulty": self.difficulty, "main_difficulty": self.main_difficulty,
            "window_limit": self.limit, "w_max": self.w_max, "k": self.k,
            "warmup_target_height": 2 * self.max_window_share_count + self.uncle_depth,
            "uncle_depth": self.uncle_depth, "max_uncles": self.max_uncles,
            "uncle_penalty": self.uncle_penalty, "q": self.q,
            "reward_atoms": self.reward_atoms, "min_output_atoms": ref.MIN_COINBASE_OUTPUT,
        }


@dataclass(slots=True)
class Share:
    parent: int
    height: int
    created_ns: int
    owner: int
    work: int
    uncles: tuple[int, ...]
    sid: bytes
    window_pd_index: int
    window_pd_since: int
    window_pd_rotation_span: int
    up: tuple[int, ...]
    span: int = 0


@dataclass
class PolicyTotals:
    miners: int
    payouts: list[int] = field(init=False)
    notes: list[int] = field(init=False)
    output_histogram: Counter = field(default_factory=Counter)
    modes: Counter = field(default_factory=Counter)
    max_live_destinations: int = 0
    extra_destination_example: dict | None = None

    def __post_init__(self) -> None:
        self.payouts = [0] * self.miners
        self.notes = [0] * self.miners

    def result(self) -> dict:
        return {
            "payout_atoms": self.payouts, "notes": self.notes,
            "output_histogram": dict(sorted(self.output_histogram.items())),
            "split_modes": dict(sorted(self.modes.items())),
            "max_live_destinations_per_miner_at_pool_blocks": self.max_live_destinations,
            "extra_destination_example": self.extra_destination_example,
        }


class Model:
    def __init__(self, config: Config, seed: int, check_spans: bool = False):
        self.c = config
        self.mean_share_seconds = float(config.effective_share_seconds)
        self.seed = seed
        self.weights = config.miner_weights
        self.n = len(self.weights)
        self.cdf = list(itertools.accumulate(self.weights))
        self.events_rng = random_stream(seed, "events", config.distribution, config.share_seconds)
        self.owner_rng = random_stream(seed, "owners", config.distribution, config.share_seconds)
        self.main_rng = random_stream(seed, "main", config.distribution, config.share_seconds)
        self.id_rng = random_stream(seed, "ids", config.distribution, config.share_seconds)
        self.split_rng = random_stream(seed, "split", config.distribution, config.share_seconds)
        self.shares: list[Share] = []
        self.children: dict[int, list[int]] = {}
        # Last entry is a non-mining reference observer with the same delivery rule.
        self.tips = [-1] * (self.n + 1)
        self.pd_indices = [0] * self.n
        self.pd_since = [0] * self.n
        self.pd_rotation_spans = [0] * self.n
        self.labels: dict[tuple[str, int, int], bytes] = {}
        self.label_owners: dict[bytes, int] = {}
        self.deliveries: deque[tuple[int, int]] = deque()
        self.delay_ns = config.latency_ms * 1_000_000
        self.check_spans = check_spans
        self.start_ns: int | None = None
        self.end_ns: int | None = None
        self.cutoff_height: int | None = None
        self.measured: list[int] = []
        self.max_measured_height = -1
        self.found_by_miner = [0] * self.n
        self.pool_blocks = 0
        self.window_spans: Counter = Counter()
        self.window_contributions: Counter = Counter()
        self.over_depth_switch_checks = 0
        self.over_depth_switch_rejections = 0
        self.totals = {p: PolicyTotals(self.n) for p in POLICIES}

    def interval(self) -> int:
        return max(1, int(-math.log1p(-self.events_rng.random()) * self.mean_share_seconds * NS))

    def ancestor(self, index: int, steps: int) -> int:
        bit = 0
        while steps and index >= 0:
            if steps & 1:
                up = self.shares[index].up
                index = up[bit] if bit < len(up) else -1
            steps >>= 1
            bit += 1
        return index

    def plausible(self, old: int, new: int) -> bool:
        if old < 0 or self.shares[new].parent == old:
            return True
        a, b = new, old
        branch = []
        while a != b and a >= 0 and b >= 0:
            if self.shares[a].height >= self.shares[b].height:
                branch.append(a)
                a = self.shares[a].parent
            else:
                b = self.shares[b].parent
        if a < 0 or b < 0:
            return True
        if self.shares[old].height - self.shares[a].height <= self.c.uncle_depth:
            return True
        self.over_depth_switch_checks += 1
        first = self.ancestor(old, len(branch) - 1)
        first_ns = self.shares[first].created_ns if first >= 0 else self.shares[self.ancestor(old, self.shares[old].height)].created_ns
        # Header timestamps are integer seconds, as in the reference implementation.
        new_span = self.shares[new].created_ns // NS - self.shares[branch[-1]].created_ns // NS
        old_span = self.shares[old].created_ns // NS - first_ns // NS
        ok = 3 * new_span >= 2 * old_span
        self.over_depth_switch_rejections += int(not ok)
        return ok

    def adopt(self, miner: int, index: int) -> None:
        old = self.tips[miner]
        if old >= 0 and self.shares[index].work <= self.shares[old].work:
            return  # Equal work: retain the share stored first at this node.
        if not self.plausible(old, index):
            return
        self.tips[miner] = index
        if miner < self.n:
            h = self.shares[index].height + 1
            span = self.window_span(index)
            if h - self.pd_since[miner] >= span:
                self.pd_indices[miner] += 1
                self.pd_since[miner] = h
                self.pd_rotation_spans[miner] = span

    def eligible_uncles(self, parent: int, miner: int, now: int) -> tuple[int, ...]:
        if parent < 0:
            return ()
        s_height = self.shares[parent].height + 1
        included = set()
        a = parent
        for _ in range(self.c.uncle_depth):
            if a < 0:
                break
            included.update(self.shares[a].uncles)
            a = self.shares[a].parent
        eligible = []
        for h in range(max(1, s_height - self.c.uncle_depth), s_height):
            ancestor = self.ancestor(parent, self.shares[parent].height - (h - 1))
            path_child = self.ancestor(parent, self.shares[parent].height - h)
            for u in self.children.get(ancestor, ()):
                s = self.shares[u]
                known = s.owner == miner or s.created_ns + self.delay_ns <= now
                if known and u != path_child and u not in included:
                    eligible.append(u)
        eligible.sort(key=lambda u: self.shares[u].sid)
        return tuple(eligible[:self.c.max_uncles])

    def contribution_shares(self, index: int) -> tuple[list[tuple[int, int]], int]:
        start_height = self.shares[index].height
        total = count = 0
        out = []
        while index >= 0:
            s = self.shares[index]
            weight = self.c.difficulty
            for u in s.uncles:
                if start_height - self.shares[u].height >= self.c.w_max:
                    continue
                credit = self.c.difficulty * (100 - self.c.uncle_penalty) // 100
                if total + credit > self.c.limit:
                    continue
                out.append((u, credit))
                total += credit
                weight += self.c.difficulty - credit
            out.append((index, weight))
            total += weight
            count += 1
            if total >= self.c.limit or count == self.c.w_max or s.height == 0:
                break
            index = s.parent
        return out, count

    def window_span(self, index: int) -> int:
        if self.shares[index].span:
            return self.shares[index].span
        start = index
        start_height = self.shares[start].height
        total = count = 0
        while index >= 0:
            s = self.shares[index]
            bulk = False
            for power in reversed(range(len(s.up))):
                n = 1 << power
                if n > self.c.w_max - count or n > s.height + 1:
                    continue
                # In this prefix every possible uncle is within W_MAX and no credit
                # can cross L. Its complete difficulty is a cumulative-work difference.
                if s.height - n + 1 <= start_height - self.c.w_max + self.c.uncle_depth:
                    continue
                after = s.up[power]
                raw = s.work - (self.shares[after].work if after >= 0 else 0)
                if total + raw < self.c.limit:
                    total += raw
                    count += n
                    index = after
                    bulk = True
                    break
            if bulk:
                if count == self.c.w_max or index < 0:
                    break
                continue
            weight = self.c.difficulty
            for u in s.uncles:
                credit = self.c.difficulty * (100 - self.c.uncle_penalty) // 100
                if start_height - self.shares[u].height >= self.c.w_max or total + credit > self.c.limit:
                    continue
                total += credit
                weight += self.c.difficulty - credit
            total += weight
            count += 1
            if total >= self.c.limit or count == self.c.w_max or s.height == 0:
                break
            index = s.parent
        self.shares[start].span = count
        if self.check_spans:
            assert count == self.contribution_shares(start)[1], "optimized span differs from direct window"
        return count

    def label(self, policy: str, index: int) -> bytes:
        s = self.shares[index]
        rotation = 0 if policy == "fixed" else (s.window_pd_index if policy == "window" else index)
        key = (policy, s.owner, rotation)
        if key not in self.labels:
            label = hashlib.sha256(f"model-pd/{self.seed}/{policy}/{s.owner}/{rotation}".encode()).digest()
            self.labels[key] = label
            self.label_owners[label] = s.owner
        return self.labels[key]

    def pay(self, index: int, split_seed: bytes) -> None:
        contributions, count = self.contribution_shares(index)
        assert count == self.window_span(index)
        total_weight = sum(w for _, w in contributions)
        assert total_weight % self.c.difficulty == 0
        raw_units = total_weight // self.c.difficulty
        # Crossing-share overshoot, including at most MAX_UNCLES in its includer.
        ceil_limit = (self.c.limit + self.c.difficulty - 1) // self.c.difficulty
        assert raw_units <= ceil_limit + self.c.max_uncles
        self.pool_blocks += 1
        self.window_spans[count] += 1
        self.window_contributions[len(contributions)] += 1
        for policy, totals in self.totals.items():
            entries = [(self.label(policy, sid), weight) for sid, weight in contributions]
            mode, outputs = ref.split(self.c.reward_atoms, entries, split_seed, self.c.q)
            assert mode in ("exact", "sampled")
            assert sum(v for _, v in outputs) == self.c.reward_atoms
            assert len(outputs) <= min(self.c.q, ceil_limit + self.c.max_uncles)
            live = Counter(self.label_owners[pd] for pd in {p for p, _ in entries})
            live_max = max(live.values(), default=0)
            if policy == "window" and live_max > max(2, totals.max_live_destinations):
                owner = min(m for m, n in live.items() if n == live_max)
                destinations = {}
                for sid, _ in contributions:
                    s = self.shares[sid]
                    if s.owner != owner:
                        continue
                    evidence = destinations.setdefault(s.window_pd_index, {
                        "rotation_template_height": s.window_pd_since,
                        "window_span_at_rotation": s.window_pd_rotation_span,
                        "credited_share_heights": [],
                    })
                    evidence["credited_share_heights"].append(s.height)
                for evidence in destinations.values():
                    evidence["credited_share_heights"].sort()
                totals.extra_destination_example = {
                    "miner": owner, "share_height": self.shares[index].height,
                    "share_model_id": self.shares[index].sid.hex(),
                    "main_chain_shares_in_window": count,
                    "destinations": dict(sorted(destinations.items())),
                }
            totals.max_live_destinations = max(totals.max_live_destinations, live_max)
            totals.modes[mode] += 1
            totals.output_histogram[len(outputs)] += 1
            for pd, value in outputs:
                owner = self.label_owners[pd]
                totals.payouts[owner] += value
                totals.notes[owner] += 1

    def discover(self, now: int) -> int:
        owner = bisect_right(self.cdf, self.owner_rng.randrange(self.cdf[-1]))
        parent = self.tips[owner]
        height = self.shares[parent].height + 1 if parent >= 0 else 0
        uncles = self.eligible_uncles(parent, owner, now)
        up = [parent]
        while up[-1] >= 0:
            previous = self.shares[up[-1]].up
            up.append(previous[len(up) - 1] if len(up) <= len(previous) else -1)
        work = (self.shares[parent].work if parent >= 0 else 0) + self.c.difficulty * (1 + len(uncles))
        index = len(self.shares)
        sid = self.id_rng.getrandbits(256).to_bytes(32, "big")
        self.shares.append(Share(parent, height, now, owner, work, uncles, sid,
                                 self.pd_indices[owner], self.pd_since[owner],
                                 self.pd_rotation_spans[owner], tuple(up)))
        self.children.setdefault(parent, []).append(index)
        self.adopt(owner, index)
        self.deliveries.append((now + self.delay_ns, index))
        # Independent draws at every discovery preserve paired traffic traces across f/delay.
        main = self.main_rng.randrange(self.c.main_difficulty) < self.c.difficulty
        split_seed = self.split_rng.getrandbits(256).to_bytes(32, "little")
        if self.start_ns is not None and self.start_ns <= now < self.end_ns:
            self.measured.append(index)
            self.max_measured_height = max(self.max_measured_height, height)
            self.found_by_miner[owner] += 1
            if main:
                self.pay(index, split_seed)
        return index

    def run(self, event_limit: int | None = None) -> dict:
        next_mine = self.interval()
        events = 0
        while True:
            events += 1
            if event_limit is not None and events > event_limit:
                raise RuntimeError("self-test event bound exceeded")
            if self.deliveries and self.deliveries[0][0] <= next_mine:
                now, index = self.deliveries.popleft()
                for miner in range(self.n + 1):
                    if miner != self.shares[index].owner:
                        self.adopt(miner, index)
            else:
                now = next_mine
                self.discover(now)
                next_mine += self.interval()
            observer = self.tips[-1]
            if (self.start_ns is None and observer >= 0
                    and self.shares[observer].height >= 2 * self.c.max_window_share_count + self.c.uncle_depth):
                self.start_ns = now + 1
                self.end_ns = self.start_ns + self.c.duration_ns
            if self.end_ns is not None and now >= self.end_ns:
                if self.cutoff_height is None:
                    self.cutoff_height = max(self.max_measured_height, self.shares[observer].height) + self.c.uncle_depth + 2
                if (now >= self.end_ns + self.delay_ns
                        and self.shares[observer].height >= self.cutoff_height
                        and all(t == observer for t in self.tips)):
                    break
        canonical, credited = set(), set()
        index = self.tips[-1]
        while index >= 0:
            canonical.add(index)
            credited.update(self.shares[index].uncles)
            index = self.shares[index].parent
        assert not canonical.intersection(credited)
        main_count = sum(i in canonical for i in self.measured)
        uncle_count = sum(i in credited for i in self.measured)
        orphan_count = len(self.measured) - main_count - uncle_count
        for totals in self.totals.values():
            assert sum(totals.payouts) == self.pool_blocks * self.c.reward_atoms
            assert sum(totals.notes) == sum(int(n) * count for n, count in totals.output_histogram.items())
        return {
            "found_shares": len(self.measured), "canonical_shares": main_count,
            "included_uncles": uncle_count, "uncredited_shares": orphan_count,
            "found_by_miner": self.found_by_miner, "pool_blocks": self.pool_blocks,
            "window_span_histogram": dict(sorted(self.window_spans.items())),
            "window_contribution_histogram": dict(sorted(self.window_contributions.items())),
            "over_depth_switch_checks_node_local": self.over_depth_switch_checks,
            "over_depth_switch_rejections_node_local": self.over_depth_switch_rejections,
            "warmup_seconds": self.start_ns / NS,
            "cooldown_seconds": (now - self.end_ns) / NS,
            "policies": {p: t.result() for p, t in self.totals.items()},
        }


def moments(values: list[float | int | None]) -> dict:
    values = [v for v in values if v is not None]
    if not values:
        return {"observations": 0, "mean": None, "sample_variance": None,
                "standard_error_of_mean": None}
    mean = statistics.fmean(values)
    variance = statistics.variance(values) if len(values) > 1 else None
    return {"observations": len(values), "mean": mean, "sample_variance": variance,
            "standard_error_of_mean": math.sqrt(variance / len(values)) if variance is not None else None}


def summarize(config: Config, trials: list[dict]) -> dict:
    days = float(config.days)
    blocks_day = float(Fraction(DAY, 1) / config.effective_share_seconds * Fraction(config.difficulty, config.main_difficulty))
    ceil_limit = (config.limit + config.difficulty - 1) // config.difficulty
    result = {
        "config": config.public(), "replicates": len(trials),
        "expected_pool_blocks_month": blocks_day * days,
        "expected_found_shares_month": float(Fraction(DAY, 1) * config.days / config.effective_share_seconds),
        "nominal_design_outputs_day": min(config.k * DAY / config.share_seconds, 720 * float(config.pool_fraction) * (config.q + 1)),
        "nominal_effective_interval_outputs_day": min(float(config.k * DAY / config.effective_share_seconds), 720 * float(config.pool_fraction) * (config.q + 1)),
        "strict_model_outputs_per_block": min(config.q, ceil_limit + config.max_uncles),
        "upper_expected_model_outputs_day": blocks_day * min(config.q, ceil_limit + config.max_uncles),
        "found_shares_month": moments([t["found_shares"] for t in trials]),
        "pool_blocks_month": moments([t["pool_blocks"] for t in trials]),
        "included_uncle_fraction": moments([t["included_uncles"] / t["found_shares"] if t["found_shares"] else None for t in trials]),
        "uncredited_share_fraction": moments([t["uncredited_shares"] / t["found_shares"] if t["found_shares"] else None for t in trials]),
        "off_canonical_share_fraction": moments([(t["included_uncles"] + t["uncredited_shares"]) / t["found_shares"] if t["found_shares"] else None for t in trials]),
        "policies": {},
    }
    total_weight = sum(config.miner_weights)
    for policy in POLICIES:
        totals = [t["policies"][policy] for t in trials]
        miners = []
        for i, weight in enumerate(config.miner_weights):
            payout = moments([t["payout_atoms"][i] for t in totals])
            variance = payout["sample_variance"]
            payout["coefficient_of_variation"] = math.sqrt(variance) / payout["mean"] if variance is not None and payout["mean"] else None
            miners.append({"miner": i, "hash_fraction": weight / total_weight,
                           "payout_atoms_month": payout,
                           "notes_per_day": moments([t["notes"][i] / days for t in totals])})
        hist = Counter()
        for t in totals:
            hist.update({int(n): count for n, count in t["output_histogram"].items()})
        block_values = [n for n, count in hist.items() for _ in range(count)]
        pooled_blocks = moments(block_values) if block_values else None
        if pooled_blocks is not None:
            # Consecutive windows overlap. A sqrt(n) iid-block standard error would
            # overstate precision; uncertainty is measured between whole trials instead.
            pooled_blocks.pop("standard_error_of_mean")
        result["policies"][policy] = {
            "outputs_per_day": moments([sum(t["notes"]) / days for t in totals]),
            "outputs_per_block": pooled_blocks,
            "output_histogram": dict(sorted(hist.items())), "miners": miners,
            "max_live_destinations_per_miner_at_pool_blocks": max(t["max_live_destinations_per_miner_at_pool_blocks"] for t in totals),
            "extra_destination_examples": [{"trial_index": i, **t["extra_destination_example"]}
                                           for i, t in enumerate(totals) if t["extra_destination_example"]][:3],
        }
    return result


def self_test() -> None:
    floor_case = Config(main_difficulty=1 << 22, pool_fraction=Fraction(1, 100))
    assert floor_case.nominal_difficulty == 10_485
    assert floor_case.difficulty == 100_000
    assert floor_case.effective_share_seconds == Fraction(4_687_500, 16_384)
    assert floor_case.max_window_share_count == 84
    assert (Fraction(DAY, 1) / floor_case.effective_share_seconds
            * Fraction(floor_case.difficulty, floor_case.main_difficulty)) == Fraction(36, 5)
    five_percent = Config(main_difficulty=1 << 22, pool_fraction=Fraction(1, 20))
    assert five_percent.nominal_difficulty == 52_428
    assert five_percent.effective_share_seconds == Fraction(937_500, 16_384)
    assert Config(main_difficulty=1 << 22, pool_fraction=Fraction(1, 2)).effective_share_seconds == 30
    try:
        Config(main_difficulty=50_000)
    except ValueError as error:
        assert "D_share > D_main" in str(error)
    else:
        raise AssertionError("main-only work is outside the thinning model")
    # This model's fast span must agree with a direct walk over nontrivial forks/uncles.
    c = Config(pool_fraction=Fraction(1, 2), days=Fraction(1, 20), w_max=64, miners=(1, 1, 1, 1))
    m = Model(c, 7, check_spans=True)
    result = m.run(event_limit=3_000)
    graph = {}
    for i, s in enumerate(m.shares):
        graph[s.sid] = {"parent": m.shares[s.parent].sid if s.parent >= 0 else ref.ZERO32,
                        "side_height": s.height, "difficulty": c.difficulty,
                        "cum_difficulty": s.work, "timestamp": s.created_ns // NS,
                        "pd": m.label("share", i), "uncles": [m.shares[u].sid for u in s.uncles]}
    for i in range(0, len(m.shares), 7):
        actual, _ = m.contribution_shares(i)
        expected = ref.window(m.shares[i].sid, graph, c.limit, c.w_max, c.uncle_penalty)
        assert [(m.label("share", s), w) for s, w in actual] == expected
    for s in m.shares:
        for u in s.uncles:
            valid, why = ref.uncle_eligible(c.uncle_depth,
                                           m.shares[s.parent].sid, s.height,
                                           m.shares[u].sid, graph)
            assert valid, why
            assert m.shares[u].owner == s.owner or m.shares[u].created_ns + m.delay_ns <= s.created_ns
    # The capped, low-fraction case exercises uncle exclusion at the oldest edge.
    capped = Model(Config(share_seconds=10, pool_fraction=Fraction(1, 100),
                          latency_ms=5_000, days=Fraction(1, 50), w_max=8,
                          miners=(1, 1, 1, 1)), 11, check_spans=True)
    capped.run(event_limit=3_000)
    assert any(s.span == 8 for s in capped.shares)
    zero = Model(Config(latency_ms=0, pool_fraction=Fraction(1, 2), days=Fraction(1, 20), w_max=32, miners=(1,)), 9)
    z = zero.run(event_limit=3_000)
    assert z["included_uncles"] == z["uncredited_shares"] == 0
    assert z["found_shares"] == z["canonical_shares"]
    for p in POLICIES:
        assert z["policies"][p]["payout_atoms"] == [z["pool_blocks"] * zero.c.reward_atoms]
    # A single owner must receive all M even when per-share labels force sampled mode.
    sampled = Model(Config(pool_fraction=Fraction(1, 100), miners=(1,)), 3, check_spans=True)
    for h in range(300):
        sampled.discover((h + 1) * sampled.c.share_seconds * NS)
    sampled.pay(sampled.tips[0], bytes(32))
    assert sampled.totals["share"].modes["sampled"] == 1
    for p in POLICIES:
        assert sampled.totals[p].payouts == [sampled.c.reward_atoms]
    again = Model(c, 7, check_spans=True).run(event_limit=3_000)
    assert result == again, "same model/seed must reproduce the result"
    # L=16D does not imply <=16 contributions: the crossing includer can add an uncle.
    graph = {}

    def append(parent, uncles=()):
        sid = (len(graph) + 1).to_bytes(32, "little")
        previous = graph.get(parent)
        graph[sid] = {"parent": parent or ref.ZERO32,
                      "side_height": previous["side_height"] + 1 if previous else 0,
                      "difficulty": c.difficulty, "pd": sid, "uncles": list(uncles),
                      "cum_difficulty": (previous["cum_difficulty"] if previous else 0) + c.difficulty * (1 + len(uncles))}
        return sid

    root = append(None)
    uncle = append(root)
    parent = append(root)
    tip = append(parent, [uncle])
    for _ in range(15):
        tip = append(tip)
    contributions = ref.window(tip, graph, 16 * c.difficulty, 64, c.uncle_penalty)
    assert ref.uncle_eligible(c.uncle_depth, parent, graph[parent]["side_height"] + 1, uncle, graph)[0]
    assert len(contributions) == 17 and sum(w for _, w in contributions) == 17 * c.difficulty
    mode, outputs = ref.split(c.reward_atoms, contributions, bytes(32), c.q)
    assert mode == "exact" and len(outputs) == 17
    # Literal current-span rotation need not keep only two destinations: the span can
    # shrink, and an uncle can precede the oldest main-chain share in the window.
    four = Model(Config(latency_ms=5_000, pool_fraction=Fraction(1, 2),
                         days=Fraction(1, 5), miners=(3, 1, 1, 1)), 1, check_spans=True)
    trace = four.run(event_limit=5_000)
    example = trace["policies"]["window"]["extra_destination_example"]
    assert example is not None and len(example["destinations"]) == 3
    graph = {}
    for i, s in enumerate(four.shares):
        graph[s.sid] = {"parent": four.shares[s.parent].sid if s.parent >= 0 else ref.ZERO32,
                        "side_height": s.height, "difficulty": four.c.difficulty,
                        "pd": four.label("window", i),
                        "uncles": [four.shares[u].sid for u in s.uncles]}
    contributions = ref.window(bytes.fromhex(example["share_model_id"]), graph,
                               four.c.limit, four.c.w_max, four.c.uncle_penalty)
    destinations = {pd for pd, _ in contributions if four.label_owners[pd] == example["miner"]}
    assert len(destinations) == 3
    print("self-test: reference windows/uncles, minimum floor, unsupported regime, zero latency, conservation, reproducibility and both bound counterexamples passed")


def run_trial(job: tuple[Config, int]) -> dict:
    config, seed = job
    return Model(config, seed).run()


def write_rotation_fixture(path: Path) -> None:
    """A small math/API fixture, not a mined or retarget-validated network trace."""
    c = Config(latency_ms=5_000, pool_fraction=Fraction(1, 2),
               days=Fraction(1, 5), miners=(3, 1, 1, 1))
    m = Model(c, 1, check_spans=True)
    result = m.run(event_limit=5_000)
    example = result["policies"]["window"]["extra_destination_example"]
    assert example is not None and example["share_height"] == 161
    candidate = next(i for i, s in enumerate(m.shares) if s.sid.hex() == example["share_model_id"])
    target_owner = example["miner"]
    nodes = []
    graph = {}
    for i, s in enumerate(m.shares[:candidate + 1]):
        # Canonical small field limbs make the abstract identities convenient for a
        # Rust PdSource trace. They are labels, not claims of mining-key derivations.
        pd = s.window_pd_index.to_bytes(4, "little") + s.owner.to_bytes(4, "little") + bytes(24)
        parent = m.shares[s.parent].sid if s.parent >= 0 else ref.ZERO32
        uncles = [m.shares[u].sid for u in s.uncles]
        graph[s.sid] = {"parent": parent, "side_height": s.height, "difficulty": c.difficulty,
                        "cum_difficulty": s.work, "timestamp": s.created_ns // NS,
                        "pd": pd, "uncles": uncles}
        nodes.append({"id": s.sid.hex(), "parent": parent.hex(), "height": s.height,
                      "difficulty": c.difficulty, "cum_difficulty": s.work,
                      "timestamp": s.created_ns // NS, "pd": pd.hex(),
                      "owner": s.owner, "pd_index": s.window_pd_index,
                      "uncles": [u.hex() for u in uncles]})
    inputs = []
    since, index = None, 10
    for height in (132, 146, 147, 149, 156, 160):
        tip = m.ancestor(candidate, m.shares[candidate].height - height)
        span = m.window_span(tip)
        h = height + 1
        since = h if since is None else since
        if h - since >= span:
            index += 1
            since = h
        inputs.append({"tip_id": m.shares[tip].sid.hex(), "parent_height": height,
                       "parent_window_span": span, "template_height": h,
                       "expected_pd_index": index})
    assert [x["expected_pd_index"] for x in inputs] == [10, 10, 11, 11, 11, 12]
    contributions = ref.window(m.shares[candidate].sid, graph, c.limit, c.w_max, c.uncle_penalty)
    own = {pd for pd, _ in contributions if int.from_bytes(pd[4:8], "little") == target_owner}
    assert {int.from_bytes(pd[:4], "little") for pd in own} == {10, 11, 12}
    payload = {
        "kind": "mechanical-current-span-counterexample", "seed": 1,
        "python": platform.python_version(),
        "scope": "integer window and payout API inputs; not PoW, retarget or full-header validation",
        "config": c.public(), "model_sha256": digest_file(Path(__file__)),
        "reference_sha256": digest_file(REFERENCE),
        "production_sha256": {str(p): digest_file(ROOT / p) for p in (
            "crates/kd-p2pool/src/payout.rs", "crates/kd-p2pool/src/pool.rs", "crates/kd-p2pool/src/math.rs")},
        "target_owner": target_owner, "candidate_id": m.shares[candidate].sid.hex(),
        "candidate_window_span": m.window_span(candidate),
        "initial_next_pd_index": 10, "job_inputs": inputs, "nodes": nodes,
        "expected_live_pd_indices": [10, 11, 12],
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("x") as out:
        out.write(json.dumps(payload, sort_keys=True, indent=2) + "\n")


def interrupted(_signal, _frame) -> None:
    raise KeyboardInterrupt


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--self-test", action="store_true")
    p.add_argument("--write-rotation-fixture", type=Path)
    p.add_argument("--days", type=Fraction, default=Fraction(30))
    p.add_argument("--replicates", type=int, default=8)
    p.add_argument("--seed", type=int, default=0)
    p.add_argument("--main-difficulty", type=int, default=DEFAULT_MAIN_DIFFICULTY)
    p.add_argument("--workers", type=int, default=1)
    p.add_argument("--share-seconds", type=int, nargs="+", default=[30])
    p.add_argument("--latency-seconds", type=Fraction, nargs="+", default=[Fraction(1, 2), Fraction(1), Fraction(2), Fraction(5)])
    p.add_argument("--pool-fractions", type=Fraction, nargs="+", default=[Fraction(1, 100), Fraction(1, 20), Fraction(1, 2)])
    p.add_argument("--distributions", choices=["equal100", "whale50"], nargs="+", default=["equal100", "whale50"])
    p.add_argument("--output", type=Path)
    args = p.parse_args()
    if args.self_test:
        self_test()
        return
    if args.write_rotation_fixture is not None:
        write_rotation_fixture(args.write_rotation_fixture)
        return
    if args.output is None or not 1 <= args.replicates <= 1024 or not 1 <= args.workers <= 8:
        p.error("--output is required; --replicates must be in [1,1024], --workers in [1,8]")
    if args.output.exists() or args.output.with_suffix(".trials.jsonl").exists():
        p.error("output already exists; choose a fresh path")
    try:
        cases = [Config(t, int(d * 1_000), f, dist, args.days, main_difficulty=args.main_difficulty)
                 for t, d, f, dist in itertools.product(args.share_seconds, args.latency_seconds, args.pool_fractions, args.distributions)]
    except ValueError as error:
        p.error(str(error))
    if any(d * 1000 != int(d * 1000) for d in args.latency_seconds):
        p.error("latencies must be exact whole milliseconds")
    try:
        commit = subprocess.check_output(["git", "-C", str(ROOT), "rev-parse", "HEAD"], text=True).strip()
    except (subprocess.CalledProcessError, FileNotFoundError):
        commit = None
    metadata = {
        "schema_version": 1, "model": "stationary-homogeneous-delay-v1",
        "parent_commit": commit, "python": platform.python_version(),
        "workers": args.workers, "base_seed": args.seed,
        "model_sha256": digest_file(Path(__file__)), "reference_sha256": digest_file(REFERENCE),
        "network_spec_sha256": digest_file(ROOT / "spec/06-network.md"),
        "wallet_spec_sha256": digest_file(ROOT / "spec/07-wallet.md"),
        "assumptions": ["fixed hashrates/difficulties/reward; no retarget dynamics",
                        "Poisson share discoveries; uniform common propagation delay to all other miners",
                        "instantaneous main-block propagation; every found pool main block is accepted",
                        "honest miners, complete reachability, no withholding or RPC/Stratum delays",
                        "random ordering labels and independent uniform split seeds; no cryptographic work",
                        "full steady-state warmup and converged uncle-depth cooldown",
                        "monthly variance is between independent seeds; no claimed confidence coverage"],
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    summaries = []
    started = time.monotonic()
    raw_path = args.output.with_suffix(".trials.jsonl")
    jobs = [(c, args.seed + r) for c in cases for r in range(args.replicates)]
    signal.signal(signal.SIGTERM, interrupted)
    with ExitStack() as stack:
        pool = stack.enter_context(ProcessPoolExecutor(max_workers=args.workers)) if args.workers > 1 else None
        results = iter(pool.map(run_trial, jobs, chunksize=1) if pool else map(run_trial, jobs))
        raw = stack.enter_context(raw_path.open("x"))
        raw.write(json.dumps({"kind": "metadata", **metadata}, sort_keys=True) + "\n")
        try:
            for case_no, c in enumerate(cases, 1):
                trials = []
                for r in range(args.replicates):
                    seed = args.seed + r
                    result = next(results)
                    trials.append(result)
                    raw.write(json.dumps({"kind": "trial", "case": c.public(), "seed": seed, "result": result}, sort_keys=True) + "\n")
                    raw.flush()
                    print(f"case {case_no}/{len(cases)}, seed {seed}: {result['found_shares']} shares, {result['pool_blocks']} blocks; elapsed {time.monotonic() - started:.1f}s", file=sys.stderr, flush=True)
                summaries.append(summarize(c, trials))
        except BaseException:
            if pool:
                # Cancel queued trials, then join only the bounded trials already running.
                # Do not leave workers behind or signal unrelated server processes.
                pool.shutdown(wait=True, cancel_futures=True)
            raise
    with args.output.open("x") as out:
        out.write(json.dumps({"metadata": metadata, "cases": summaries}, sort_keys=True, indent=2) + "\n")


if __name__ == "__main__":
    main()
