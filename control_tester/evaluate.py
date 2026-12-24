"""Run the control tests and apply approved exceptions."""
import json
from datetime import date

from .checks import CHECKS, EvidenceError

PASS, FAIL, EXCEPTION = "PASS", "FAIL", "EXCEPTION"
NOT_TESTED, NOT_APPLICABLE = "NOT TESTED", "NOT APPLICABLE"
REQUIRED = ("control", "resource", "reason", "approved_by", "expires")


def load_exceptions(path):
    """Read the exception register. Incomplete entries are rejected."""
    with open(path, encoding="utf-8") as handle:
        entries = json.load(handle)
    register = {}
    for entry in entries:
        missing = [field for field in REQUIRED if not entry.get(field)]
        if missing:
            raise ValueError(f"exception {entry} is missing: {', '.join(missing)}")
        if entry["control"] not in CHECKS:
            raise ValueError(f"exception names unknown control {entry['control']}")
        key = (entry["control"], entry["resource"])
        if key in register:
            raise ValueError(f"duplicate exception for {key[0]} {key[1]}")
        register[key] = dict(entry, expires=date.fromisoformat(entry["expires"]))
    return register


def evaluate(controls, evidence, as_of, exceptions=None):
    exceptions = exceptions or {}
    return [_test(control, evidence, as_of, exceptions) for control in controls]


def _test(control, evidence, as_of, exceptions):
    result = {"control": control, "population": 0, "open": [], "excepted": [], "note": ""}
    try:
        population, deviations = CHECKS[control["id"]](evidence, as_of)
    except EvidenceError as error:
        return dict(result, status=NOT_TESTED, note=str(error))
    except (KeyError, TypeError, ValueError, AttributeError) as error:
        return dict(result, status=NOT_TESTED,
                    note=f"evidence has an unexpected format ({type(error).__name__}: {error})")

    result["population"] = population
    for resource, condition in deviations:
        exception = exceptions.get((control["id"], resource))
        if exception and exception["expires"] >= as_of:
            result["excepted"].append((resource, condition, exception))
        else:
            if exception:
                condition += f" (exception expired {exception['expires']})"
            result["open"].append((resource, condition))

    if result["open"]:
        status = FAIL
    elif result["excepted"]:
        status = EXCEPTION
    elif population == 0:
        status = NOT_APPLICABLE
    else:
        status = PASS
    return dict(result, status=status)
