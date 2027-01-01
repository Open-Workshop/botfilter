"""Prepare a Kibana dashboard update offline from GET /api/dashboards/<id>."""

import json
import sys
from copy import deepcopy


ENGINES = "cb289a8e-9d56-5ee6-a3a5-2ae3a1562992"
ARCHIVES = "7e551ce7-9e3b-46c1-8f06-c95da78a0af6"
CRAWLERS = '"crawler_verified","crawler_pending"'
BLOCKED = '"crawler_archive_verified","crawler_archive_pending"'


def sources(obj):
    if isinstance(obj, dict):
        if isinstance(obj.get("query"), str):
            yield obj
        for value in obj.values():
            yield from sources(value)
    elif isinstance(obj, list):
        for value in obj:
            yield from sources(value)


def archive_table(original):
    panel = deepcopy(original)
    panel["id"] = ARCHIVES
    config = panel["config"]
    # Share the dashboard's two log formats and its User-Agent classification.
    base, _, rest = config["data_source"]["query"].partition("| WHERE reason IN (")
    _, marker, rest = rest.partition("| EVAL ua=")
    engine, end, _ = rest.partition("| STATS ")
    if not marker or not end or "engine=CASE(" not in engine or "host_name =" not in base:
        raise ValueError("Check the crawler table and its engine classification before migrating")
    config["title"] = "Запросы архивов, заблокированные до скачивания · по поисковикам и хостам"
    config["data_source"]["query"] = (
        base
        + f'| WHERE action=="deny" AND reason IN ({BLOCKED})\n'
        + '| STATS n=COUNT(*) BY agent,host_name,reason\n'
        + marker + engine
        + '| STATS `Заблокировано запросов`=SUM(n), '
        + '`Адрес подтверждён`=SUM(CASE(reason=="crawler_archive_verified",n,0)), '
        + '`Адрес ещё проверяется`=SUM(CASE(reason=="crawler_archive_pending",n,0)) '
        + 'BY `Поисковик`=engine, `Хост`=host_name\n'
        + '| SORT `Заблокировано запросов` DESC'
    )
    config["rows"] = [{"column": name} for name in ("Поисковик", "Хост")]
    config["metrics"] = [{"column": name} for name in (
        "Заблокировано запросов", "Адрес подтверждён", "Адрес ещё проверяется",
    )]
    return panel


def migrate(snapshot):
    if snapshot["id"] != "botfilter-challenge-funnel":
        raise ValueError("Wrong dashboard")
    data = deepcopy(snapshot["data"])
    panels = data["panels"]
    (section,) = [p for p in panels if any(t["id"] == ENGINES for t in p.get("panels", []))]
    children = section["panels"]
    if any(t["id"] == ARCHIVES for t in children):
        return data
    table = next(t for t in children if t["id"] == ENGINES)
    extra = archive_table(table)
    # Keep search engines out of the visitor panels and count their requests in
    # the original crawler totals. Actual permissions still use action=="allow".
    for source in sources(panels):
        q = source["query"]
        if '"crawler_verified"' not in q and '"crawler_pending"' not in q:
            continue
        if CRAWLERS not in q or "crawler_archive_" in q:
            raise ValueError("Unexpected crawler classification in dashboard")
        q = q.replace(CRAWLERS, CRAWLERS + "," + BLOCKED)
        for status in ("verified", "pending"):
            q = q.replace(f'reason=="crawler_{status}"',
                          f'reason IN ("crawler_{status}","crawler_archive_{status}")')
        source["query"] = q
    extra["grid"]["y"] += table["grid"]["h"]
    for child in children:
        if child["grid"]["y"] >= extra["grid"]["y"]:
            child["grid"]["y"] += extra["grid"]["h"]
    children.insert(children.index(table) + 1, extra)
    return data


if __name__ == "__main__":
    json.dump(migrate(json.load(sys.stdin)), sys.stdout, ensure_ascii=False, indent=2)
    print()
