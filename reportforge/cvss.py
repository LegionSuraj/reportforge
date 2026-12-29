"""CVSS v3.1 base score, following the FIRST specification."""

WEIGHTS = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "UI": {"N": 0.85, "R": 0.62},
    "C": {"H": 0.56, "L": 0.22, "N": 0.0},
    "I": {"H": 0.56, "L": 0.22, "N": 0.0},
    "A": {"H": 0.56, "L": 0.22, "N": 0.0},
}
PR = {"U": {"N": 0.85, "L": 0.62, "H": 0.27},
      "C": {"N": 0.85, "L": 0.68, "H": 0.5}}


def _roundup(value):
    n = int(round(value * 100000))
    return n / 100000 if n % 10000 == 0 else (n // 10000 + 1) / 10


def base_score(vector):
    try:
        prefix, *parts = vector.strip().split("/")
        if prefix != "CVSS:3.1":
            raise ValueError
        m = dict(p.split(":") for p in parts)
        scope = m["S"]
        w = {k: WEIGHTS[k][m[k]] for k in WEIGHTS}
        pr = PR[scope][m["PR"]]
    except (KeyError, ValueError):
        raise ValueError(f"Invalid CVSS 3.1 vector: {vector!r}") from None

    iss = 1 - (1 - w["C"]) * (1 - w["I"]) * (1 - w["A"])
    if scope == "U":
        impact = 6.42 * iss
    else:
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    if impact <= 0:
        return 0.0
    total = impact + 8.22 * w["AV"] * w["AC"] * pr * w["UI"]
    if scope == "C":
        total *= 1.08
    return _roundup(min(total, 10))


def severity(score):
    if score >= 9.0:
        return "Critical"
    if score >= 7.0:
        return "High"
    if score >= 4.0:
        return "Medium"
    if score > 0:
        return "Low"
    return "Info"
