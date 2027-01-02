"""One-time Kibana migration for detached preview counts using Botfilter decisions."""
from copy import deepcopy
import json
import sys

GROUP = "2eb5a6bf-7cab-4d89-8514-d329a82b0ad1"
TABLE = "969d4524-2e5b-4bb0-8266-802309620f87"
ARCHIVES = "7e551ce7-9e3b-46c1-8f06-c95da78a0af6"


def queries(item):
    if isinstance(item, list):
        for child in item:
            yield from queries(child)
    elif isinstance(item, dict):
        if isinstance(item.get("query"), str):
            yield item
        for child in item.values():
            yield from queries(child)


def migrate(snapshot):
    if snapshot["id"] != "botfilter-challenge-funnel":
        raise ValueError("Wrong dashboard")
    data = deepcopy(snapshot["data"])
    panels = data["panels"]
    if any(p["id"] == GROUP for p in panels):
        return data
    section, = [p for p in panels if any(t["id"] == ARCHIVES for t in p.get("panels", []))]
    source = next(t for t in section["panels"] if t["id"] == ARCHIVES)
    for entry in queries(data):
        q = entry["query"]
        q = q.replace('robot = reason IN ("crawler_verified"', 'robot = STARTS_WITH(reason, "social_") OR reason IN ("crawler_verified"')
        q = q.replace('reason=="declared_api_bot","Заявленные API-боты"', 'STARTS_WITH(reason,"social_"),"Превью соцсетей",reason=="declared_api_bot","Заявленные API-боты"')
        q = q.replace('action=="allow" AND reason=="valid_session", "Действующая cookie"', 'action=="allow" AND STARTS_WITH(reason,"social_"), "Превью соцсетей",\n    action=="allow" AND reason=="valid_session", "Действующая cookie"')
        if '| WHERE reason=="declared_api_bot" OR agent RLIKE' in q:
            q = q.replace('| WHERE reason=="declared_api_bot" OR', '| WHERE NOT STARTS_WITH(reason,"social_")\n| WHERE reason=="declared_api_bot" OR')
        entry["query"] = q
    intro = panels[0]["config"]
    intro["content"] = intro["content"].replace("распознанные поисковики и заявленные API-боты", "распознанные поисковики, превью соцсетей и заявленные API-боты")
    table = deepcopy(source)
    table["id"] = TABLE
    table["grid"]["y"] = 0
    config = table["config"]
    config["title"] = "Заявленный клиент · запросы по решению фильтра без проверки подлинности"
    config["rows"] = [{"column": "Клиент"}]
    config["metrics"] = [{"column": name} for name in (
        "Запросов", "К странице", "К обложке", "К robots.txt", "Блокировки API", "Блокировки архивов", "Блокировки Storage", "Прочие блокировки"
    )]
    q, sep, _ = config["data_source"]["query"].partition('| WHERE action=="deny"')
    if not sep or "botfilter.decision" not in q:
        raise ValueError("Unexpected source")
    config["data_source"]["query"] = q + '''| WHERE STARTS_WITH(reason, "social_")
| EVAL client=COALESCE(TO_STRING(labels.botfilter_crawler_engine),TO_STRING(botfilter_crawler_engine),"unknown")
| STATS `Запросов`=COUNT(*),
    `К странице`=COUNT(*) WHERE reason=="social_preview",
    `К обложке`=COUNT(*) WHERE reason=="social_cover",
    `К robots.txt`=COUNT(*) WHERE reason=="social_robots",
    `Блокировки API`=COUNT(*) WHERE reason=="social_api_denied",
    `Блокировки архивов`=COUNT(*) WHERE reason=="social_archive_denied",
    `Блокировки Storage`=COUNT(*) WHERE reason=="social_storage_denied",
    `Прочие блокировки`=COUNT(*) WHERE reason=="social_denied"
  BY `Клиент`=CASE(client=="telegram_or_max","Telegram или MAX",client=="vk","ВКонтакте",client=="ok","Одноклассники",client=="wechat","WeChat",client=="discord","Discord",client=="qq","QQ",client=="twitter","X / Twitter",client)
| SORT `Запросов` DESC'''
    y = section["grid"]["y"] + 1
    for p in panels:
        if p["grid"]["y"] >= y:
            p["grid"]["y"] += 1
    panels.insert(panels.index(section)+1, {
        "title": "Соцсети · запросы превью и блокировки", "collapsed": True,
        "id": GROUP, "grid": {"y": y}, "panels": [table],
    })
    return data


if __name__ == "__main__":
    json.dump(migrate(json.load(sys.stdin)), sys.stdout, ensure_ascii=False, indent=2)
