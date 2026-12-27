"""Priority level of each alert (AG-39).

Every alert gets a level among low, medium, high and critical. The level
starts from the severity of its rule (how bad that kind of event is) and
goes up when the same user repeats it (how persistent they are):

| Rule | Starts at | From ALERT_LEVEL_STEP_COUNTS[0] (5) | From [1] (10) | Highest |
|------|-----------|-------------------------------------|---------------|---------|
| A1 forbidden access       | high   | critical | critical | critical |
| A2 repeated denials       | medium | high     | critical | critical |
| A3 sensitive modification | high   | critical | critical | critical |
| A4 abnormal call          | medium | high     | high     | high     |
| A5 approval fatigue       | low    | medium   | high     | high     |

Why (detailed in docs/alert-severity.md):
- A1 and A3 target data or changes the user's role does not allow, so they
  start high. A1 only fires on a protected document: a public one is never
  refused for lack of permission.
- A2 is a pattern of refusals, not a harm in itself: medium, rising with the
  number of refusals (automated or insistent attempts).
- A4 is often a model mistake (unknown tool, wrong arguments) and touches no
  protected data: medium, never above high.
- A5 refuses and leaks nothing: low, rising when the user keeps being asked,
  because a person asked too often ends up accepting without reading.

One exception (AG-79): an A3 alert about a change that really ran without an
approval is critical at once (UNAPPROVED_CHANGE_LEVEL). It means a control was
bypassed, so one time is already too many.

The level is computed from the rule and the count only, never from a
document ID or name, so it reveals nothing more than the alert itself.
"""
from backend.config import ALERT_LEVEL_STEP_COUNTS

LEVELS = ("low", "medium", "high", "critical")

# Rule -> (level it starts at, highest level it can reach).
RULE_LEVELS = {
    "A1": ("high", "critical"),
    "A2": ("medium", "critical"),
    "A3": ("high", "critical"),
    "A4": ("medium", "high"),
    "A5": ("low", "high"),
}

# Level of A3 when a change ran without a valid approval, whatever the count.
UNAPPROVED_CHANGE_LEVEL = "critical"


def priority_level(rule: str, count: int) -> str:
    """Level of one alert: the rule's start level, one step up per threshold reached."""
    start, highest = RULE_LEVELS[rule]
    steps = sum(1 for threshold in ALERT_LEVEL_STEP_COUNTS if count >= threshold)
    index = min(LEVELS.index(start) + steps, LEVELS.index(highest))
    return LEVELS[index]
