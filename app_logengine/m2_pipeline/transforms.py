import datetime

x = datetime.datetime.now()
connectionTuple = ("168.10.28",420,"TCP")
##2026-11-20T14:32:10 | ERROR | 192.168.1.15:443:TCP | user_42 | {"action": "login_failed", "code": 401}
import datetime


def normalize(record: tuple) -> dict:
    date, level, connection = record

    date_str = date.strftime("%Y-%m-%d %H:%M:%S") if isinstance(date, datetime.datetime) else str(date)

    level_str = str(level).strip().lower()

    ip, port, proto = connection
    connection_str = f"{ip} : {port} : {proto}"

    return {
        "date": date_str,
        "level": level_str,
        "connection": connection_str,
    }


def normalize_data(flux):
    return map(normalize, flux)

#test avec variables dummy
test_iter = iter([
    (datetime.datetime.now(), "ERROR", ("192.168.1.15", 443, "TCP")),
    (datetime.datetime.now(), "WARNING", ("10.0.0.8", 22, "TCP")),
])

for item in normalize_data(test_iter):
    print(item)


    