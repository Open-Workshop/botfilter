"""Add CAPTCHA display diagnostics to a Botfilter dashboard snapshot."""
from copy import deepcopy
import json
import sys

GROUP = "afa16a46-c22e-58fd-87eb-7e9f8390a734"
FUNNEL = "21369cb3-776c-57e3-a182-061c6d28b873"
BREAKDOWN = "fed7c3bb-703d-5578-bceb-69331720ac46"
DISPLAY = "562c0165-dc8d-4c54-986e-6da848f0567c"
REJECTIONS = "cbd5b296-5221-4d6c-9366-1f067310d224"
ORIGIN = "0b14f832-a004-4a2d-bfb1-c700718be635"


def migrate(snapshot):
    if snapshot["id"] != "botfilter-challenge-funnel":
        raise ValueError("Wrong dashboard")
    data = deepcopy(snapshot["data"])
    group = next(p for p in data["panels"] if p["id"] == GROUP)
    panels = group["panels"]
    by_id = {p["id"]: p for p in panels}
    if DISPLAY in by_id:
        if not {REJECTIONS, ORIGIN}.issubset(by_id):
            raise ValueError("Incomplete dashboard")
        return data
    base = by_id[FUNNEL]
    query = base["config"]["data_source"]["query"]
    cohort, found, _ = query.partition("| STATS v0=")
    if not found or "lifetime=MAX(ttl)" not in cohort or "flow IS NOT NULL" not in cohort:
        raise ValueError("Unexpected funnel query")
    y = by_id[BREAKDOWN]["grid"]["y"]
    for p in panels:
        if p["grid"]["y"] >= y:
            p["grid"]["y"] += 22

    def table(key, x, top, width, height, title, source, row, *metrics):
        p = deepcopy(base)
        p.update(id=key, grid=dict(x=x, y=top, w=width, h=height))
        cfg = p["config"]
        cfg.update(title=title, rows=[{"column": row}], metrics=[{"column": m} for m in metrics])
        cfg["data_source"]["query"] = source
        panels.append(p)

    display = cohort.replace("lifetime=MAX(ttl)", '''image_err=COUNT(*) WHERE ev=="botfilter.challenge_image_error",
        load_err=COUNT(*) WHERE ev=="botfilter.challenge_load_error",
        left_page=COUNT(*) WHERE ev=="botfilter.challenge_pagehide",
        hidden=COUNT(*) WHERE ev=="botfilter.challenge_hidden",
        refused_report=COUNT(*) WHERE ev=="botfilter.challenge_report_denied",
        lost_report=COUNT(*) WHERE ev=="botfilter.challenge_report_error",
        lifetime=MAX(ttl)''')
    display += '''| WHERE cap>0 AND page_n>0
| EVAL result=CASE(
    viewed>0, "Показ подтверждён",
    cap_ok>0 OR failed>0, "Есть ответ без подтверждения показа",
    refused_report>0, "Браузер получил 403 при подтверждении",
    lost_report>0, "Браузер не смог подтвердить показ",
    image_err>0, "Не удалось декодировать картинки",
    load_err>0, "Не удалось получить задание",
    left_page>0, "Уход со страницы до показа",
    hidden>0, "Картинки готовы в скрытой вкладке",
    cap_no>0, "Браузер заблокирован",
    unavailable>0 AND issued==0, "Сервис не выдал задание",
    NOT expired, "Ещё ждём подтверждения",
    issued>0, "Задание выдано, причина неизвестна",
    "Задание не выдано, причина неизвестна")
| STATS `Проверки`=COUNT(*), `С заданием`=COUNT(*) WHERE issued>0 BY `Результат`=result
| SORT `Проверки` DESC'''
    table(DISPLAY, 0, y, 29, 13, "Показ CAPTCHA · один результат на проверку с отправленной страницей",
          display, "Результат", "Проверки", "С заданием")

    rejects = query.split("| WHERE", 1)[0] + '''| WHERE @timestamp>=?_tstart AND @timestamp<=?_tend
| WHERE COALESCE(labels.botfilter_event,botfilter_event)=="botfilter.display_rejected"
| EVAL d=labels.botfilter_outcome_detail
| STATS `Запросы`=COUNT(*) BY `Причина отказа`=CASE(
    d=="invalid_ticket","Повреждён или неверен токен задания",
    d=="wrong_instance","Не совпал идентификатор сервера",
    d=="ticket_time","Срок задания истёк или время неверно",
    d=="changed_user_agent","Изменился User-Agent",
    d=="no_flow","У задания нет ID проверки",
    d=="invalid_flow","Неверен токен страницы",
    d=="crawler","Краулер",
    d=="headless","Браузер без интерфейса","Другая причина")
| SORT `Запросы` DESC'''
    table(REJECTIONS, 29, y, 19, 13, "HTTP 403 при отправке данных о показе · по времени запроса",
          rejects, "Причина отказа", "Запросы")

    origin = cohort.replace("lifetime=MAX(ttl)", '''screen_n=COUNT(*) WHERE ev=="botfilter.browser_check_escalated" AND labels.botfilter_outcome_detail=="unrecognized_screen_size",
        lifetime=MAX(ttl)''')
    origin += '''| WHERE cap>0 AND issued>0
| STATS `С заданием`=COUNT(*), `Показ подтверждён`=COUNT(*) WHERE viewed>0,
    `Без подтверждения`=COUNT(*) WHERE viewed==0,
    `Прошли CAPTCHA`=COUNT(*) WHERE cap_ok>0
  BY `Причина CAPTCHA`=CASE(screen_n>0,"Нестандартное разрешение при автопроверке",
    reason=="background_timeout","Истёк срок фоновой проверки",
    reason=="background_escalated","Ответ на фоновую проверку",
    auto_cap>0 OR auto_n>0,"Другие причины после автопроверки","Сразу при запросе")
| EVAL `Показ, % от выданных`=ROUND(100.0*`Показ подтверждён`/`С заданием`,2)
| KEEP `Причина CAPTCHA`, `С заданием`, `Показ подтверждён`, `Без подтверждения`, `Показ, % от выданных`, `Прошли CAPTCHA`
| SORT `С заданием` DESC'''
    table(ORIGIN, 0, y + 13, 48, 9, "Сколько показов подтверждено после выдачи задания",
          origin, "Причина CAPTCHA", "С заданием", "Показ подтверждён", "Без подтверждения",
          "Показ, % от выданных", "Прошли CAPTCHA")
    return data


if __name__ == "__main__":
    json.dump(migrate(json.load(sys.stdin)), sys.stdout, ensure_ascii=False, indent=2)
