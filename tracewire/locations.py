"""Builds the Locations page's data: one row per internet host with its country and owner. No Qt code in here."""

from collections import Counter

from .hosts import _ip_sort_key, _join

TOP_COUNTRIES = 5
TOP_ORGANISATIONS = 6

# What the Country column says while there is no answer yet
_WAITING_TEXT = {
    "off": "Turned off",
    "pending": "Looking up...",
    "paused": "Waiting",
    "none": "Unknown",
    "local": "Not public",
}


def build_locations(connection_rows, resolver):
    """Group the internet connections by remote host and add what is known about each host.

    resolver: a GeoResolver, or None to leave every host unlooked-up."""
    groups = {}
    for row in connection_rows:
        if row["listening"] or row["cells"][7] != "Internet":
            continue
        address = row["key"][3].split("%")[0]
        if not address:
            continue
        group = groups.setdefault(address, {"connections": 0, "programs": set()})
        group["connections"] += 1
        if row["cells"][0] != "-":
            group["programs"].add(row["cells"][0])

    rows, countries, organisations = [], Counter(), Counter()
    looked_up = 0
    for address, group in groups.items():
        info, state = resolver.lookup(address) if resolver is not None else (None, "off")
        programs = sorted(group["programs"], key=str.lower)
        if info:
            looked_up += 1
            country = info["country"] or "Unknown"
            city = info["city"] or "-"
            organisation = info["org"] or "-"
            countries[country] += group["connections"]
            if info["org"]:
                organisations[info["org"]] += group["connections"]
        else:
            country, city, organisation = _WAITING_TEXT.get(state, "Unknown"), "-", "-"
        cells = [address, country, city, organisation, str(group["connections"]), _join(programs)]
        rows.append({
            "key": address,
            "cells": cells,
            "sort": [_ip_sort_key(address), country.lower(), city.lower(), organisation.lower(),
                     group["connections"], cells[5].lower()],
            # Search looks through the full program list, not the shortened "+2 more" text in the table.
            "search": " ".join([address, country, city, organisation] + programs).lower(),
        })

    ranked = countries.most_common()
    top = ranked[:TOP_COUNTRIES]
    other = sum(count for _name, count in ranked[TOP_COUNTRIES:])
    if other:
        top.append(("Other", other))
    return {
        "rows": rows,
        "countries": top,
        "organisations": organisations.most_common(TOP_ORGANISATIONS),
        "hosts": len(groups),
        "looked_up": looked_up,
    }