"""Migrate a Botfilter dashboard snapshot. Existing decision documents stay intact."""
from copy import deepcopy
import json
import sys

from social_dashboard import GROUP as SOCIAL_GROUP, TABLE as SOCIAL_TABLE, queries

GROUP = "54542fa8-1865-41dc-80cb-ea428ce720f8"
TABLE = "56ae901f-0e61-48ba-8e2f-87bed534a1c9"


def migrate(snapshot):
    if snapshot["id"] != "botfilter-challenge-funnel":
        raise ValueError("Wrong dashboard")
    data = deepcopy(snapshot["data"])
    panels = data["panels"]
    if any(p["id"] == GROUP for p in panels):
        return data
    section = next(p for p in panels if p["id"] == SOCIAL_GROUP)
    table = deepcopy(next(p for p in section["panels"] if p["id"] == SOCIAL_TABLE))
    for entry in queries(data):
        q = entry["query"]
        q = q.replace('robot = STARTS_WITH(reason, "social_")',
                      'robot = STARTS_WITH(reason, "ai_") OR STARTS_WITH(reason, "social_")')
        q = q.replace('STARTS_WITH(reason,"social_"),"Превью соцсетей"',
                      'STARTS_WITH(reason,"ai_"),"ИИ-краулеры",STARTS_WITH(reason,"social_"),"Превью соцсетей"')
        q = q.replace('action=="allow" AND STARTS_WITH(reason,"social_"), "Превью соцсетей"',
                      'action=="allow" AND STARTS_WITH(reason,"ai_"), "ИИ-краулеры",\n    action=="allow" AND STARTS_WITH(reason,"social_"), "Превью соцсетей"')
        q = q.replace('| WHERE NOT STARTS_WITH(reason,"social_")',
                      '| WHERE NOT STARTS_WITH(reason,"social_") AND NOT STARTS_WITH(reason,"ai_")')
        entry["query"] = q
    intro = panels[0]["config"]
    intro["content"] = intro["content"].replace("поисковики, превью соцсетей", "поисковики, ИИ-краулеры, превью соцсетей")
    table["id"] = TABLE
    config = table["config"]
    config["title"] = "Решения Botfilter по названию из User-Agent · подлинность не проверяется"
    config["rows"] = [{"column": "Краулер"}]
    config["metrics"] = [{"column": name} for name in (
        "Запросов", "Разрешено на сайте", "Разрешено изображений Storage",
        "Запрещено архивов", "Запрещено запросов API", "Другие отказы",
    )]
    q, sep, _ = config["data_source"]["query"].partition('| WHERE STARTS_WITH(reason, "social_")')
    if not sep or "botfilter.decision" not in q:
        raise ValueError("Unexpected preview query")
    config["data_source"]["query"] = q + '''| WHERE STARTS_WITH(reason, "ai_")
| EVAL client=COALESCE(TO_STRING(labels.botfilter_crawler_engine),TO_STRING(botfilter_crawler_engine),"unknown")
| STATS `Запросов`=COUNT(*),
    `Разрешено на сайте`=COUNT(*) WHERE reason=="ai_page",
    `Разрешено изображений Storage`=COUNT(*) WHERE reason=="ai_image",
    `Запрещено архивов`=COUNT(*) WHERE reason=="ai_archive_denied",
    `Запрещено запросов API`=COUNT(*) WHERE reason=="ai_api_denied",
    `Другие отказы`=COUNT(*) WHERE reason IN ("ai_denied","ai_storage_denied")
  BY `Краулер`=CASE(client=="bytespider","Bytespider",client=="gptbot","GPTBot",client=="claudebot","ClaudeBot",client=="meta-externalagent","Meta-ExternalAgent",client=="ccbot","CCBot",client)
| SORT `Запросов` DESC'''
    y = section["grid"]["y"] + 1
    for p in panels:
        if p["grid"]["y"] >= y:
            p["grid"]["y"] += 1
    panels.insert(panels.index(section)+1, {
        "title": "ИИ-краулеры · чтение сайта и блокировки", "collapsed": True,
        "id": GROUP, "grid": {"y": y}, "panels": [table],
    })
    return data


if __name__ == "__main__":
    json.dump(migrate(json.load(sys.stdin)), sys.stdout, ensure_ascii=False, indent=2)
