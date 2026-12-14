from __future__ import annotations

from dataclasses import dataclass, field
from statistics import median
from typing import Any, Callable

from .native_backend import NativeCancelled, run_benchmark

from ..i18n import tr


OPERATIONS_PER_ROUND = 1_000_000
ROUNDS = 3


@dataclass
class DeviceMeasurements:
    device: str
    rates: list[float] = field(default_factory=list)
    elapsed: list[float] = field(default_factory=list)
    error: str | None = None


@dataclass(frozen=True)
class Comparison:
    devices: dict[str, DeviceMeasurements]
    paused: bool

    def rates_and_leader(self) -> tuple[dict[str, float], str | None]:
        rates = {label: median(result.rates) for label, result in self.devices.items() if len(result.rates) == ROUNDS}
        if len(rates) != 2:
            return rates, None
        fastest = max(rates, key=rates.__getitem__)
        slower = next(label for label in rates if label != fastest)
        if rates[fastest] / rates[slower] < 1.05:
            return rates, None
        if min(self.devices[fastest].rates) <= max(self.devices[slower].rates):
            return rates, None
        return rates, fastest


def compare_devices(
    on_progress: Callable[[int, str, dict[str, Any]], None],
    *,
    cancel_requested: Callable[[], bool] | None = None,
) -> Comparison:
    devices = {label: DeviceMeasurements(label) for label in ("CPU", "GPU")}
    for round_index in range(ROUNDS):
        order = ("GPU", "CPU") if round_index % 2 else ("CPU", "GPU")
        for label in order:
            result = devices[label]
            if result.error:
                continue
            rate = 0.0
            done = None
            on_progress(round_index + 1, label, {"type": "preparing"})

            def handle_event(event: dict[str, Any]) -> None:
                nonlocal rate, done
                match event["type"]:
                    case "backend":
                        result.device = event["name"]
                    case "progress":
                        rate = event["rate"]
                    case "done":
                        done = event
                on_progress(round_index + 1, label, event)

            try:
                if cancel_requested is not None and cancel_requested():
                    return Comparison(devices, paused=True)
                run_benchmark(
                    "sha256", label.lower(), OPERATIONS_PER_ROUND, handle_event, cancel_requested=cancel_requested,
                )
            except (NativeCancelled, KeyboardInterrupt):
                return Comparison(devices, paused=True)
            except (OSError, RuntimeError) as error:
                result.error = str(error)
                continue
            if done and done["state"] == "paused":
                return Comparison(devices, paused=True)
            if (
                done and done["state"] == "complete" and done["tested"] == OPERATIONS_PER_ROUND
                and "elapsed" in done and rate > 0
            ):
                result.rates.append(rate)
                result.elapsed.append(done["elapsed"])
            else:
                result.error = tr("El motor no confirmó una medición completa.")
    return Comparison(devices, paused=False)
