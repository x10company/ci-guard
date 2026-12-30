# -*- coding: utf-8 -*-
"""Сторож: не пускает в коммит ключи, огромные файлы и абсолютные пути.

Зачем: однажды из репозитория пришлось выгребать живые ключи — токены сервисов,
ключи облака, внутренний JWT. Половина лежала не строкой,
а запасным значением после чтения окружения (`process.env.X || "..."`), поэтому
глазами не находилась. Без сторожа это вернётся первым же коммитом.

Запуск:
    python tools/check-secrets.py --staged     проверить то, что в индексе (хук)
    python tools/check-secrets.py --all        проверить всё дерево (CI)
    python tools/check-secrets.py FILE...      проверить конкретные файлы

Код возврата 1 — есть находки.
"""
import argparse
import io
import os
import math
import re
import subprocess
import sys
from collections import Counter

def _repo_root():
    """Корень репозитория — от git, а не «на два уровня выше себя».

    Раньше корень вычислялся из расположения файла, и стоило положить сторож не
    в tools/, как он начинал проверять соседний каталог и бодро сообщал «чисто».
    Именно так он однажды пропустил .env с живыми ключами в соседнем проекте.
    """
    here = os.path.dirname(os.path.abspath(__file__))
    try:
        out = subprocess.run(["git", "rev-parse", "--show-toplevel"],
                             capture_output=True, text=True, encoding="utf-8", cwd=here)
        if out.returncode == 0 and out.stdout.strip():
            return os.path.abspath(out.stdout.strip())
    except OSError:
        pass
    return os.path.dirname(here)


def _koren_iz_argumentov():
    """Корень, заданный явно: --koren <путь>.

    Нужен, когда сторож лежит НЕ внутри проверяемого репозитория. В CI его
    выкачивают отдельным шагом в подкаталог, и у того подкаталога свой .git —
    тогда git rev-parse отдаёт корень сторожа, и он проверяет сам себя,
    сообщая «чисто». Проверено опытом 21.08: код возврата 0 на репозитории,
    который вообще не смотрели.
    """
    a = sys.argv
    if "--koren" in a:
        i = a.index("--koren")
        if i + 1 < len(a):
            return os.path.abspath(a[i + 1])
    return None


REPO = _koren_iz_argumentov() or _repo_root()

# «bin» здесь НЕТ намеренно. В проектах .NET это выхлоп, а в проектах на
# скриптах — каталог с КОДОМ: у трёх наших направлений весь продукт лежит именно
# в bin/, и сторож их не проверял вовсе. Найдено 07.09.2026.
#
# Та же ошибка была в .gitignore набора и там уже исправлена — а здесь осталась.
# Одно знание («bin — это выхлоп») жило в двух местах, починили одно.
# Выхлоп сборки отсекается ниже, по SKIP_PUTI, парой каталогов.
SKIP_DIRS = {
    ".git", "node_modules", "obj", "__pycache__", ".venv", "venv",
    ".vs", ".idea", "dist", "build", "packages", ".playwright",
    # _probe — сохранённые страницы чужих сайтов из проб: их токены не наши,
    # а разбирать их сторожу нечем, кроме шума.
    "_probe",
    # Профили браузеров: там куки и состояние сеансов. Это рабочие данные
    # запущенных программ, а не наш код — сторожу там делать нечего.
    "chromium-profile", "chrome-profile", "chrome_profile", "chrome-data",
}

# Пропускаем не по имени каталога, а по паре: так «bin» с кодом остаётся под
# проверкой, а выхлоп сборки — нет.
SKIP_PUTI = ("bin/Debug", "bin/Release", "bin/x64", "bin/x86")


def propustit_put(rel):
    """Отсечь выхлоп сборки, не отсекая каталоги кода с тем же именем."""
    put = rel.replace("\\", "/")
    return any(("/" + kus + "/") in ("/" + put) or put.startswith(kus + "/")
               for kus in SKIP_PUTI)
SKIP_EXT = {
    ".png", ".jpg", ".jpeg", ".gif", ".ico", ".webp", ".pdf", ".zip", ".gz",
    ".7z", ".rar", ".exe", ".dll", ".pdb", ".so", ".dylib", ".mp4", ".avi",
    ".woff", ".woff2", ".ttf", ".eot", ".bundle", ".pyc", ".lock",
}

MAX_MB = 50          # предупреждаем заранее: жёсткий предел GitHub — 100 МБ
MAX_SCAN_MB = 12     # файлы крупнее не сканируем построчно, только по размеру

# ── что считаем ключом ────────────────────────────────────────────────────────
# Именованные, чтобы в сообщении было понятно, что именно нашли.
PATTERNS = [
    ("Airtable PAT",        re.compile(r"\bpat[A-Za-z0-9]{14}\.[a-f0-9]{64}\b")),
    ("Facebook-токен",      re.compile(r"\bEAA[A-Za-z0-9]{40,}\b")),
    ("токен Telegram-бота", re.compile(r"\b\d{8,10}:[A-Za-z0-9_-]{35}\b")),
    ("JWT",                 re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
    ("приватный ключ",      re.compile(r"-----BEGIN (?:RSA |OPENSSH |EC |DSA |PGP )?PRIVATE KEY")),
    ("AWS-ключ",            re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("Slack-токен",         re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b")),
    ("ключ Anthropic",      re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}")),
    ("ключ OpenAI",         re.compile(r"\bsk-[A-Za-z0-9]{32,}\b")),
    ("токен GitHub",        re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b")),
    ("токен GitHub (pat)",  re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b")),
    # Личный токен Asana: 2/<номер>/<номер>:<32 hex>, прежний вид — 1/<номер>:<32 hex>.
    # Имя слева может быть любым, а сам токен без заглавных: ни HEXKEY, ни
    # pohozhe_na_klyuch его не признают. Не видел его и gitleaks (29.12.2026).
    ("токен Asana",         re.compile(
        # После \n, \r, \t внутри строки буква — часть экранирования, а не слова.
        r"(?:(?<![A-Za-z0-9_])|(?<=\\[nrt]))(?:2/[0-9]{5,20}/[0-9]{5,20}|1/[0-9]{5,20}):[A-Fa-f0-9]{32}(?![A-Za-z0-9])")),
    # Логин с паролем внутри адреса: socks5://login:pass@host:port.
    #
    # Зачем отдельным правилом. 18.09.2026 страж назвал «чисто» двенадцать
    # файлов, где пароль боевой прокси стоял в сорока одной строке ровно в
    # таком виде. Мимо прошли все правила разом, и каждое по своей причине:
    # имени слева нет (значение лежит в элементе списка), на известные образцы
    # пароль провайдера не похож, а энтропии ему не хватает — такие пароли
    # короткие и произносимые. То же сказала и свежая копия из ci-guard.
    #
    # Ловим оба порядка, потому что в ходу оба: стандартный
    # scheme://логин:пароль@хост:порт и наш реестровый
    # scheme://хост:порт@логин:пароль. Различать их правилу не нужно — в обоих
    # случаях в строке лежит пароль.
    #
    # Заглушка в начале гасит сборку адреса из переменных, а она как раз и есть
    # правильное решение: "socks5://%s:%s@%s:%d" и
    # f'socks5://{USER}:{PASS}@{HOST}:{PORT}' — находкой быть не должны.
    # Обратная сторона: пароль с процентом (URL-кодированный %40) правило
    # пропустит. Это осознанный обмен — ложные срабатывания на каждом
    # правильно написанном файле дороже.
    ("логин с паролем в адресе", re.compile(r"""(?ix)
        \b [a-z][a-z0-9+.-]{1,15} ://
        (?! [^\s@'"]* [${}%<>*] )
        [A-Za-z0-9_.~+-]{2,64} :
        [A-Za-z0-9_.~+-]{4,64} @
        [A-Za-z0-9_.~+-]{2,128}
        """)),
]

# Файлы вида KEY=значение (.env и подобные). Там ключи лежат не в кавычках и не
# похожи ни на один образец: RUNWARE_API_KEY, ANTHROPIC_API_KEY, пароли SSH.
# Ловим по имени слева и длине значения справа.
ENVLINE = re.compile(
    r"""(?ix)
    ^\s*
    (?P<name> [A-Z0-9_]* (?: KEY | TOKEN | SECRET | PASSWORD | PASSWD | PWD | API ) [A-Z0-9_]* )
    \s* = \s*
    (?P<val> [^\s'"#]{16,} )
    \s*$
    """
)

# hex-ключ, но только если он присвоен переменной с говорящим именем —
# иначе ловится каждый хеш коммита и каждый md5 в дампе
HEXKEY = re.compile(
    r"""(?ix)
    # Ведущий \b не годится: в SERVICE_API_KEY перед API стоит подчёркивание,
    # а оно символ слова — границы нет, правило молчит. Требуем не-букву,
    # тогда SCREAMING_SNAKE ловится, а monkey — нет.
    (?: ^ | [^A-Za-z0-9] )
    (?: api[_-]?key | apikey | secret | token | password | passwd | pwd | auth[_-]?key )
    \b [^\n]{0,20} ['"] ([a-f0-9]{32,64}) ['"]
    """
)

# hex-ключ у имени, где говорящее слово — часть имени: ClientSecret, SecretKey.
#
# Зачем отдельно от HEXKEY. Тот требует не-букву перед словом и границу после:
# в ClientSecret перед Secret стоит «t», в SecretKey после Secret — «K».
# KAVYCHKI имя видит, но значение отдаёт pohozhe_na_klyuch, а 32 hex без
# заглавных она ключом не считает. 29.12.2026 мимо прошло свойство C#
# `ClientSecret { get; set; } = "…"` и то же имя в JSON.
#
# Между именем и значением допускаем закрывающую кавычку имени (json, словарь,
# config["X"]; в том числе \" и "" внутри строки), блок { get; set; } и до 30
# знаков без кавычек, запятых и точек с запятой: за любым из них значение уже
# принадлежит другому имени ("tokenType": "x", "hash": "…"; max_tokens=512,
# revision="…"). Запятую допускаем только сразу за кавычкой имени — это пара
# словаря { "clientSecret", "…" }.
#
# Чего не видит:
# - значение без кавычек (yaml, <ClientSecret>…</ClientSecret>), в обратных
#   кавычках, в """…""", на следующей строке, hex другой длины, чем 32–64;
# - имя и значение в разных полях: {"name": "ClientSecret", "value": "…"};
# - имена без слова из списка: SigningKey, AppKey, EncryptionKey;
# - запасное значение после process.env.X и GetEnvironmentVariable("X"): такую
#   строку целиком гасит ALLOW.
# Где шумит: хеш в кавычках в пределах 30 знаков от говорящего имени —
# TokenRevision = "…", expect(hashPassword(pw)).toBe("…").
HEX_V_IMENI = re.compile(
    r"""(?ix)
    (?<![A-Za-z0-9_-])
    (?P<name> [A-Za-z0-9_-]*
              (?: secret | token | password | passwd | pwd
                | (?: api | auth | access | private ) [_-]? key )
              [A-Za-z0-9_-]* )
    (?![A-Za-z0-9_-])
    (?: \\? ['"] ){0,2}
    (?: \s* \{ [^{}'"\n]{0,60} \} )?
    (?: (?<=['"]) \s* , \s* | [^'",;\n]{0,30} )
    (?: ['"] ){1,2} (?P<val> [a-f0-9]{32,64} ) \\? ['"]
    """)
# Имя говорит, что в значении не секрет, а отпечаток или номер: TokenHash,
# token_id, PublicKeyToken. Каждое слово здесь — дыра: добавлять только по случаю.
# Id — с учётом регистра и границы, иначе API_KEY_ANDROID кончается на «ID».
HEX_NE_SEKRET = re.compile(
    r"(?i:cache|sort|idempot|public)"
    r"|(?i:hash|md5|sha[0-9]*|checksum|digest|fingerprint|etag)$"
    r"|(?:[a-z0-9]I[dD]|[_-][iI][dD])$")


def hex_v_imeni(line):
    """(имя, значение) для hex-ключа у имени вида ClientSecret, или None."""
    m = HEX_V_IMENI.search(line)
    while m:
        if not HEX_NE_SEKRET.search(m.group("name")):
            return m.group("name"), m.group("val")
        # Дальше ищем от конца ИМЕНИ, а не совпадения: иначе исключённое имя
        # унесло бы с собой следующее вместе с его значением.
        m = HEX_V_IMENI.search(line, m.end("name"))
    return None


# Строка «имя=значение», где имя ЛЮБОЕ, а значение выглядит случайным.
#
# Зачем отдельно от ENVLINE. То правило смотрит на имя слева и работает только
# в файлах вида .env. 19.08 мимо него прошёл ключ `sav=4iXxez…` в обычном .md:
# имя поля не содержало ни key, ни token, ни secret, а файл был README.
# Значение же было настоящим ключом — соседние строки в том же блоке кто-то
# уже заменил заглушками, а это забыл.
#
# Поэтому здесь смотрим не на имя, а на значение: длина, три класса символов
# и энтропия Шеннона. Порог 3.9 бит на символ подобран замером по всему дереву:
# 15 срабатываний, все настоящие ключи, ложных ноль.
ENTROPIYA = re.compile(
    r"^\s*(?P<name>[A-Za-z][A-Za-z0-9_.-]{1,40})\s*=\s*"
    r"(?P<val>[A-Za-z0-9_.~+/=-]{24,})\s*$")

# Ключ в кавычках: NAME = "значение".
#
# Зачем отдельно от ENVLINE: то правило требует значение БЕЗ кавычек и работает
# только в .env-подобных файлах. Из-за этого 22.08.2026 страж не видел пароль
# root в BackUps/Leads/panel-tunnel.py — там было `PWD = "..."`, то есть имя
# говорящее, а форма записи не совпала ни с одним образцом. Он же лежал в
# Он же лежал в .env соседнего проекта и в документе по серверам — и все три
# раза страж молчал.
KAVYCHKI = re.compile(r"""(?ix)
    \b (?P<name> [A-Za-z0-9_]* (?: KEY | TOKEN | SECRET | PASSWORD | PASSWD | PWD | PASS )
                 [A-Za-z0-9_]* )
    (?:
        # Необязательная кавычка перед двоеточием — это json: "SecretKey": "…".
        # Без неё правило не видело ключи в appsettings.json, а файл
        # лежит в git. Нашлось 23.08.2026, когда разбирали остаток находок.
        ['"]? \s* [:=] \s*
      |
        # Пара через запятую: инициализатор словаря `{ "api_token", "…" }`.
        # Так лежал живой токен сразу в четырёх файлах — и страж
        # отвечал «чисто», потому что между именем и значением стоит запятая,
        # а не знак равенства. Найдено 24.08.2026, третий случай того же класса.
        #
        # Кавычка перед запятой ОБЯЗАТЕЛЬНА: имя должно быть строкой-литералом.
        # Без неё правило ловило бы каждый вызов вида
        # `Send(botToken, "текст сообщения длиннее шестнадцати символов")`.
        ['"] \s* , \s*
    )
    (?P<q>['"]) (?P<val> [^'"\n]{16,} ) (?P=q)
    """)

# Запасное значение после чтения окружения: getenv("NAME", "ключ").
#
# Ровно тот случай, из-за которого сторож и заводился: ключ лежит не строкой,
# а вторым аргументом, и глазами не находится. Прежние правила его не видели —
# между именем и значением стоит запятая, а не знак равенства. Найдено 23.08.2026
# в соседнем проекте: getenv("…_API_KEY", "<живой ключ>") сразу в двух файлах.
ZAPASNOYE = re.compile(r"""(?ix)
    (?: getenv | environ\.get ) \s* \( \s*
    ['"] (?P<name> [A-Za-z0-9_]* (?: KEY | TOKEN | SECRET | PASSWORD | PASSWD | PWD )
                   [A-Za-z0-9_]* ) ['"]
    \s* , \s* ['"] (?P<val> [^'"\n]{16,} ) ['"]
    """)


# Запасное значение в другой форме: process.env.KEY || "значение".
# ZAPASNOYE знала только getenv() и environ.get(), а ALLOW гасила такую строку
# целиком по образцу process.env. — то есть самая ходовая в JS форма зашитого
# запасного ключа не проверялась ничем. Нашло направление 13.09.2026.
ZAPASNOYE_ILI = re.compile(r"""(?ix)
    (?: process \. env \. | env \. )
    (?P<name> [A-Za-z0-9_]* (?: KEY | TOKEN | SECRET | PASSWORD | PASSWD | PWD )
              [A-Za-z0-9_]* )
    \s* (?: \|\| | \?\? ) \s*
    ['"] (?P<val> [^'"\n]{16,} ) ['"]
    """)

# Подпись по-русски: «Пароль ключа: значение», в том числе в markdown с `**`.
# Ни ENVLINE, ни ENTROPIYA такую строку не видят — там нет знака `=`.
# Значение после подписи не должно выглядеть кодом или заглушкой: в прозе
# и в markdown после «ключ:» чаще стоит выражение (`name.match(/.../)`),
# фрагмент лога или пример вида `123456789:ABCdef...`, а не сам секрет.
KOD_ILI_ZAGLUSHKA = re.compile("[" + re.escape("{}()[]$<>|/" + chr(92) + chr(96)) + "]" + "|[.]{3}|" + chr(8230))

PODPIS_RU = re.compile(
    r"(?i)(?:парол|ключ|токен|секрет)[^:\n]{0,24}:\s*\**\s*(?P<val>[^\s*][^\s]{15,})")

# Пароль в командной строке клиента MySQL/MariaDB: `mysql -u имя -p'пароль'`.
#
# Зачем отдельным правилом. 08.10.2026 в одном из репозиториев организации
# боевой пароль базы пролежал в документах в четырёх командах такого вида, и
# страж отвечал «чисто» — как и gitleaks в проходе. Мимо прошли все правила
# разом, каждое по своей причине: имени слева нет (у ключа -p его не бывает);
# значение — 32 hex без заглавных, и pohozhe_na_klyuch ключом его не считает;
# а будь в той же строке `$HOST`, ALLOW погасил бы её целиком.
#
# Пароль у -p пишется слитно: -pЗНАЧЕНИЕ, -p'…', -p"…". С пробелом (`-p база`)
# клиент спрашивает пароль сам, а слово после пробела — имя базы, поэтому
# такую форму не ловим. То же с --password=ЗНАЧЕНИЕ: `--password значение`
# клиент тоже читает как «спроси пароль».
#
# Проверяется ДО ALLOW, а подстановку отсекаем по самому значению, а не по
# строке. Подстановкой считаем только то, что ею и является: переменную
# оболочки ($X, ${X}, $(…) — в том числе незакрытые: значение в кавычках
# обрывается на первой внутренней кавычке, и от -p"$(cat "$F")" остаётся
# «$(cat »), PowerShell ($env:X), cmd (%X%), Python (%(x)s), шаблон строки
# ({x}, {x!r}, {x:s}), заглушку в угловых скобках (<пароль>), обратные
# кавычки. Отдельный знак — `*`, `%`, `<` — подстановкой НЕ считаем: так
# пишутся настоящие пароли, а первая редакция правила, отсекавшая значение с
# любым из этих знаков, пропускала 40–80% паролей со спецзнаками (замер
# тестировщика, 09.10.2026). `$` после буквы или цифры (Xk7$mQ) — часть пароля
# в одинарных кавычках, где оболочка его не раскрывает, и подстановка в
# двойных кавычках и без кавычек, где раскрывает.
#
# Заглушкой считаем значение без единой цифры, где есть слово-заглушка ЦЕЛЫМ
# словом (русские — основой: пароля, секретный): -pPASSWORD, -p'пароль',
# -pЗНАЧЕНИЕ, -pNEW_PASSWORD, -p[password], -p'MySecurePassword'. Подстрокой
# искать нельзя: тогда фраза-пароль compass-river-tango молчала бы из-за «pass»
# внутри слова. Password2024 с цифрой находкой остаётся. Исключение для цифры —
# фраза с пробелом и словом-заглушкой: -p'Пароль от базы — в 1Password' — это
# пояснение, а не пароль.
#
# Склейка строк в коде — не пароль: значение в кавычках, начатое с пробела
# (" -p" + pw + " "), или с оператором склейки у кавычки
# (-p'" . $password . "'). Пароль короче 6 знаков не ловим: тогда -print0
# после mysql в той же строке дал бы «rint0».
#
# Чего правило не видит:
# - клиент mycli (у него `-p значение` через пробел — и есть пароль), перенос
#   строки `\` перед -p, -p\"…\" внутри bash -c "…", MYSQL_PWD=, --pass=,
#   `mysqladmin password 'X'`, пароль из строковых литералов, склеенных с -p
#   (`'-p' + 'пароль'`), пароль короче 6 знаков;
# - пароль, где подстановкой выглядит сама его часть: `$` в начале или после
#   знака, <…>, {…}, %…%, !…! внутри, пробел в начале, «...». Замер
#   09.10.2026, 20 000 случайных паролей длиной 12–20 со всеми знаками
#   препинания: мимо 0,5–1,2%.
# Где шумит: путь с mysql в той же строке перед ключом на -p
# (`/usr/include/mysql -pedantic`, `/var/lib/mysql -preserve`).
#
# Слово mysql, продолженное дефисом (mysql-client, mysql-server, имя правила
# mysql-parol-v-komande), командой не считается: 09.10.2026 v1.0.5 не пустила
# в журнал проверки строку «правило mysql-parol-v-komande … -pedantic/-preserve».
# Утилит mysql с дефисом нет (mysql_upgrade — через подчёркивание). А у MariaDB
# все утилиты — mariadb-что-то (dump, binlog, show, slap, upgrade, hotcopy…),
# поэтому mariadb с любым продолжением из букв через дефис — команда. Первая
# редакция v1.0.6 перечисляла пять из них, и остальные молчали (тестировщик).
MYSQL_KOMANDA = re.compile(
    r"(?<![\w-])(?:(?:mysql|mysqldump|mysqladmin|mysqlcheck|mysqlimport|mysqlshow"
    r"|mysqlbinlog|mysqlpump|mysqlslap|mysql_upgrade|mysqlsh|mariabackup|xtrabackup)"
    r"|mariadb(?:-[a-z]+)*)(?![\w-])")
# Перед ключом — пробел или начало элемента списка аргументов: ["mysqldump", "-pX"].
MYSQL_KLYUCH = re.compile(
    r"""(?:(?<=\s)|(?<=["'\[,(]))(?:-p|--password=)"""
    r"""(?:'(?P<v1>[^'\n]*)'|"(?P<v2>[^"\n]*)"|(?P<v3>[^\s'"`;|&()<>]+))""")
_MYSQL_PODST = (
    r"\$\{[^}\n]*\}?|\$\([^)\n]*\)?|\$env:\w+|%[A-Za-z_]\w*%|![A-Za-z_]\w*!|%\([A-Za-z_]\w*\)[sdrfi]"
    r"|\{[A-Za-z_][\w.\[\]'\"]*(?:![rsa])?(?::[^}\n]*)?\}|<[^<>\n]*>|`[^`\n]*`|`[A-Za-z][\w./-]*\s")
# В одинарных кавычках `$` после буквы или цифры — часть пароля, иначе — подстановка.
MYSQL_PODSTANOVKA_ODINARNYE = re.compile(_MYSQL_PODST + r"|(?<![A-Za-z0-9])\$[A-Za-z_]\w*")
MYSQL_PODSTANOVKA = re.compile(_MYSQL_PODST + r"|\$[A-Za-z_]\w*")
# Склейка строк в коде: кавычка рядом с оператором склейки (" . $x . ", ' + x + ').
MYSQL_SKLEJKA = re.compile(r"""["']\s*[.+]\s|\s[.+]\s*["']""")
MYSQL_ZAGLUSHKA_SLOVA = {
    "pass", "password", "passwd", "pwd", "value", "secret", "placeholder", "dummy",
    "sample", "example", "changeme"}
# Русские — основой: слово меняет окончание (пароля, секретный, значения).
MYSQL_ZAGLUSHKA_OSNOVY = ("парол", "значени", "секрет")


def mysql_zaglushka(val):
    if re.fullmatch(r"(?i)[*x.\s]+", val):
        return True
    # Слова: по разделителям и по смене регистра (MySecurePassword → My Secure Password).
    slova = [s.lower() for s in re.findall(r"[A-ZА-ЯЁ]?[a-zа-яё]+|[A-ZА-ЯЁ]+(?![a-zа-яё])", val)]
    est = any(s in MYSQL_ZAGLUSHKA_SLOVA or s.startswith(MYSQL_ZAGLUSHKA_OSNOVY) for s in slova)
    # Пояснение текстом вместо пароля: -p'Пароль от базы — в 1Password'. С
    # пробелом внутри и со словом-заглушкой — это фраза, даже если в ней цифра.
    if est and re.search(r"\s", val):
        return True
    return est and not re.search(r"[0-9]", val)


def mysql_parol(line):
    """Пароль, записанный в команде mysql/mariadb, или None."""
    k = MYSQL_KOMANDA.search(line)
    if not k:
        return None
    for m in MYSQL_KLYUCH.finditer(line, k.end()):
        odinarnye = m.group("v1") is not None
        if m.group("v3") is not None:
            val = m.group("v3")
        else:
            val = m.group("v1") if odinarnye else m.group("v2")
            if val[:1].isspace() or MYSQL_SKLEJKA.search(val):
                continue
        if "…" in val or "..." in val:
            continue
        podst = MYSQL_PODSTANOVKA_ODINARNYE if odinarnye else MYSQL_PODSTANOVKA
        ostatok = podst.sub("", val)
        if len(ostatok) < 6 or mysql_zaglushka(ostatok):
            continue
        return val
    return None

# Файл, который целиком является секретом: имя намекает, внутри одна строка.
# Так у нас лежал BackUps/ERP/.ssh_password — ни имени переменной, ни `=`,
# зацепиться не за что, и страж честно отвечал «чисто».
IMYA_SEKRETA = re.compile(r"(?i)(?:^|/)[^/]*(?:password|passwd|secret|\.key|\.pem)[^/]*$")

# Идентификаторы Airtable — адреса, а не ключи: без токена по ним ничего не сделать.
AIRTABLE_ID = re.compile(r"^(?:app|tbl|viw|fld|rec|pgl|usr|wfl)[A-Za-z0-9]{14,17}$")

# Ссылка на секрет в 1Password: op://<сейф>/<запись>[/<раздел>]/<поле>.
# Довод тот же, что у Airtable: это АДРЕС, а не значение. Без доступа к сейфу
# по нему не открыть ничего, и в репозитории такой строке самое место — ради
# этого переход на 1Password и затевается.
#
# Без правила страж останавливает КАЖДЫЙ op.env: видит слева имя вида *_KEY,
# справа длинную строку — и честно объявляет секретом. Поймано 18.09.2026 на
# первом же переезде (x10company/keitaro).
#
# Пробелы внутри разрешены намеренно: имена сейфов и записей их содержат
# («Keitaro (админка) | IM EK GG RI»). Перевод строки — нет: значение в env-файле
# занимает ровно одну строку, и без этого запрета образец совпал бы с абзацем.
OP_SSYLKA = re.compile(r"^op://[^/\n]+(?:/[^/\n]+){2,3}$")


def _entropiya(s):
    """Энтропия Шеннона в битах на символ."""
    if not s:
        return 0.0
    n = len(s)
    return -sum((k / n) * math.log2(k / n) for k in Counter(s).values())


def pohozhe_na_klyuch(val):
    # Обрамление снимаем до проверок. Иначе `fldXXXXXXXXXXXXXX` с прилипшей
    # кавычкой перестаёт совпадать с AIRTABLE_ID и уходит в находки как ключ.
    val = val.strip("'\"`«»()[]{}<>,.;:*")
    if len(val) < 16:
        return False
    if AIRTABLE_ID.match(val):
        return False
    if OP_SSYLKA.match(val):
        return False
    # Прежде отбрасывался ЛЮБОЙ чистый hex, и вместе с хешами уходили
    # 32-значные ключи сервисов — а таких большинство. Отбрасываем только
    # длины, типичные для хешей.
    if re.fullmatch(r"[0-9a-f]+", val) and len(val) in (7, 8, 10, 12, 40, 64):
        return False
    if re.fullmatch(r"[0-9]+", val):
        return False
    # нужен и нижний регистр, и верхний, и цифры — иначе это слово, а не ключ
    if not (re.search(r"[a-z]", val) and re.search(r"[A-Z]", val)
            and re.search(r"[0-9]", val)):
        return False
    return _entropiya(val) >= 3.9


# ── что ключом НЕ считаем ─────────────────────────────────────────────────────
ALLOW = [
    re.compile(r"<значение в X10_[A-Z0-9_]+"),      # наш указатель на менеджер паролей
    # заглушки в .env.example и подобных: your_bot_token, YOUR_API_KEY, <вставь сюда>
    re.compile(r"(?i)\b(?:xxx+|placeholder|example|sample|dummy|changeme|your[_-]\w+)\b"),
    re.compile(r"=\s*<[^>]+>\s*$"),
    re.compile(r"\b(?:0{16,}|1234567890)\b"),
    # Заглушки из подряд идущего алфавита: patABCDEFGHIJ..., ABCdef123.
    re.compile(r"(?i)abcdef|defghi|klmnop"),
    # Заглушки из подряд идущих цифр вперемешку с abc: patABCD1234567890.xyz123abc.
    re.compile(r"(?i)abcd1234|1234567890|xyz123"),
    re.compile(r"(?i)process\.env\.|os\.environ|GetEnvironmentVariable|input\.secret|\$env:"),
    # Отпечаток открытого ключа — не секрет: он для сверки и печатается ssh-keygen.
    re.compile(r"SHA256:[A-Za-z0-9+/=]{20,}"),
    # Открытый ключ в DER/base64 (начинается на MII) — публичная часть, не секрет.
    # Так лежит ключ расширения Chrome в manifest.json: он там обязателен и виден всем.
    re.compile(r"MII[A-Za-z0-9+/=]{20,}"),
    # Ссылка на переменную окружения, а не значение: "${X10_FOO}", "$FOO",
    # "%X10_FOO%". Оболочка и .NET подставят их при запуске.
    re.compile(r"[$][{]?[A-Za-z_][A-Za-z0-9_]*[}]?|%[A-Z][A-Z0-9_]+%"),
    # Явные выдумки из документации: MySecurePassword, SuperSecret123 и подобное.
    re.compile(r"(?i)(?:my|super|strong|test)(?:secure|secret|safe)?(?:password|pass|token)\w*"),
    # Образец формы адреса в пояснении: «значение вида type://host:port@login:pass».
    # На месте логина и пароля стоят слова-заглушки, а не значения. Нужно для
    # правила «логин с паролем в адресе»: без этого страж ругается на
    # собственные пояснения, а ругающееся зря правило выключают первым.
    re.compile(r"(?i)\b(?:host:port|login:pass(?:word)?|user(?:name)?:pass(?:word)?)\b"),
]

# Какие каталоги считаем «внутри проекта». Абсолютный путь туда ломается при
# каждом переносе, поэтому его и ловим.
#
# Список настраивается, а не зашит: у каждого проекта свои имена, а сторож —
# один файл на все репозитории. По умолчанию берём имя корня репозитория;
# переопределить можно переменной GUARD_KATALOGI через запятую.
def _katalogi_proekta():
    """Откуда берём список: переменная окружения, файл проекта, имя корня.

    Файл `.guard-katalogi` в корне репозитория — по имени каталога на строку
    или через запятую. Он нужен, когда путей внутрь проекта несколько:
    например и рабочая папка, и каталог развёртывания.
    """
    iz_sredy = os.environ.get("GUARD_KATALOGI")
    fayl = os.path.join(REPO, ".guard-katalogi")
    if iz_sredy:
        syrye = iz_sredy
    elif os.path.isfile(fayl):
        syrye = io.open(fayl, encoding="utf-8").read()
    else:
        syrye = os.path.basename(REPO)
    # Сначала отбрасываем строки-комментарии целиком, и только потом режем по
    # запятым. В обратном порядке куски пояснений попадают в список как имена
    # каталогов — проверено, так и вышло с первой редакции.
    imena = []
    for stroka in syrye.splitlines():
        stroka = stroka.strip()
        if not stroka or stroka.startswith("#"):
            continue
        imena += [x.strip() for x in stroka.split(",") if x.strip()]
    return "|".join(re.escape(x) for x in imena)


KATALOGI_PROEKTA = _katalogi_proekta()

ABS_PATH = re.compile(
    # Ловим пути ВНУТРЬ нашего дерева: их ломает каждый перенос каталога.
    # Пути в системные установки (AppData, Program Files) machine-specific,
    # но нашими переездами не ломаются — их сюда не берём, иначе сторож
    # выдаёт десятки строк на .bat с путём к python и его выключают.
    r"""['"][a-zA-Z]:[\\/]{1,2}(?:%s)[\\/]""" % KATALOGI_PROEKTA)

# Абсолютный путь ругаем только в коде. В .json и .md он сплошь и рядом законен:
# сгенерированные индексы (facebook/data/schemas/_*.json) — это перечни файлов,
# и абсолютные пути там по смыслу. Если ругаться и на них, сторож выдаёт сотни
# строк шума, после чего его просто выключают.
ABS_PATH_EXT = {".js", ".cjs", ".mjs", ".py", ".cs", ".ps1", ".sh", ".bat", ".cmd", ".php"}

# Какие файлы считаем «env-подобными»: там ключи лежат голыми, без кавычек.
ENVLIKE = re.compile(r"(?i)(?:^|/)\.env(?:\.|$)|(?:^|/)[^/]*\.env$|\.env\.[a-z]+$")

# Расширения, которые смотрим в игнорируемых файлах: конфиги и выгрузки.
# Крупные файлы обход и так пропускает по размеру.
DANNYE_EXT = {".json", ".txt", ".ini", ".cfg", ".conf", ".yaml", ".yml", ".xml"}

TEMPLATE = re.compile(r"(?i)\.(?:example|sample|template|dist)$|\.(?:example|sample|template)\.")

COMMENT = re.compile(r"^\s*(?://|#|;|\*|/\*|rem\s|REM\s)")


def is_allowed(line):
    return any(a.search(line) for a in ALLOW)


def iter_files(mode, explicit):
    if explicit:
        for f in explicit:
            yield f
        return
    if mode == "staged":
        yield from _imena_ot_git(
            ["diff", "--cached", "--name-only", "--diff-filter=ACM", "-z"])
        return
    # --all: только то, что git видит, — отслеживаемое плюс новое неигнорируемое.
    # Обход диска здесь не годится: он тащит игнорируемое (профили Chrome, bin, дампы)
    # и сторож тонет в шуме, из-за которого его выключают.
    yield from _imena_ot_git(
        ["ls-files", "--cached", "--others", "--exclude-standard", "-z"])


def _imena_ot_git(argumenty, koren=None):
    """Имена файлов от git, разделённые нулевым байтом.

    Зачем -z. По умолчанию git ЭКРАНИРУЕТ имена вне ASCII и берёт их в кавычки:
    `"leads-recovery/\\320\\232\\320\\273..."`. Такое имя не открывается, файл
    молча не читается и в счёт прочитанных не попадает — страж говорит «чисто»,
    ни разу не заглянув внутрь.

    Замерено 19.09.2026 на пробе из двух файлов с ОДНИМ И ТЕМ ЖЕ ключом:
    `файлов 3, прочитано 2`, найден только латинский. Кириллический прошёл мимо.
    Для нас это не теория: в направлениях лежат `Клики из ерп.xlsx` и `Лиды.txt`
    с именами и телефонами.

    `-z` сильнее, чем `core.quotePath=false`: тот снимает экранирование только
    для не-ASCII, а имя с кавычкой или переводом строки git закавычит всё равно.
    Нулевой байт не встречается в именах никогда.
    """
    out = subprocess.run(
        ["git"] + argumenty,
        capture_output=True, text=True, encoding="utf-8", cwd=koren or REPO,
    ).stdout
    # Без .strip(): с -z git отдаёт имя ТОЧНО, и обрезка съела бы ведущий или
    # хвостовой пробел — файл с таким именем не открылся бы и тихо выпал из
    # проверки. Поймано 19.09.2026 пробой: «файлов 3, прочитано 2».
    for imya in out.split("\0"):
        if imya:
            yield imya



# ── имя используется раньше, чем импортировано ────────────────────────────────
# py_compile такое пропускает: синтаксис верен, падает только при запуске.
# Я вносил эту ошибку дважды, автоматически подставляя os.environ и вставляя
# import os после первой попавшейся строки import — а она была в конце файла.
PY_IMPORT_OS = re.compile(
    r"^\s*(?:from\s+os(?![\w])|import\s+(?:[\w.]+\s*,\s*)*os(?![\w]))", re.M)
PY_USE_OS = re.compile(r"(?<![\w.])os\.")
PY_IMPORT_IDS = re.compile(r"^\s*from\s+ids\s+import\s+IDS", re.M)
PY_USE_IDS = re.compile(r'IDS\["')
JS_IMPORT_IDS = re.compile(r"""require\(["'][^"']*config/ids["']\)""")
JS_USE_IDS = re.compile(r"ids\.airtable\.")


def check_import_order(rel, text, findings):
    ext = os.path.splitext(rel)[1].lower()
    pairs = []
    if ext == ".py":
        pairs = [(PY_IMPORT_OS, PY_USE_OS, "os"), (PY_IMPORT_IDS, PY_USE_IDS, "IDS")]
    elif ext in (".js", ".cjs"):
        pairs = [(JS_IMPORT_IDS, JS_USE_IDS, "ids")]
    for imp, use, name in pairs:
        mu = use.search(text)
        if not mu:
            continue
        mi = imp.search(text)
        if mi and mi.start() < mu.start():
            continue
        line = text[:mu.start()].count("\n") + 1
        findings.append((rel, line, "%s используется до импорта" % name,
                         "упадёт при запуске, синтаксис при этом верный"))


KLYUCH_ZAGOLOVOK = "-----BEGIN "


def klyuchi_v_dereve(findings):
    """Приватные ключи ищем обходом диска, а не через git.

    Почему отдельно от всего остального. Список файлов страж берёт у git —
    отслеживаемое плюс новое неигнорируемое. Это верно для коммита, но у него
    есть слепое пятно: то, что в .gitignore, для git не существует, значит и для
    стража не существует.

    Именно так три копии ssh-ключа пролежали в рабочем дереве с 17.08 по
    22.08.2026: строка `*_key` в .gitignore закрыла их от коммита в первый же
    день — и в тот же день сделала невидимыми для проверки. В коммит они не
    уедут, а вот в архив, в копию каталога или в чужие руки вместе с папкой —
    уедут. Ключ должен лежать в C:\\secrets, а в репозитории не лежать вовсе.

    Поэтому здесь ходим по диску и смотрим только на первую строку файла:
    заголовок приватного ключа. Правило намеренно узкое — библиотеки, где слово
    PRIVATE KEY встречается в коде, первой строкой его не начинают.
    """
    envy = []
    for koren, katalogi, fayly in os.walk(REPO):
        katalogi[:] = [k for k in katalogi if k not in SKIP_DIRS]
        if propustit_put(os.path.relpath(koren, REPO)):
            continue
        for imya in fayly:
            polnyy = os.path.join(koren, imya)
            try:
                if os.path.getsize(polnyy) > 20000:
                    continue
                with io.open(polnyy, encoding="utf-8", errors="strict") as f:
                    pervaya = f.readline(80)
            except (OSError, UnicodeDecodeError):
                continue
            if pervaya.startswith(KLYUCH_ZAGOLOVOK) and "PRIVATE KEY" in pervaya:
                rel = os.path.relpath(polnyy, REPO).replace("\\", "/")
                findings.append((rel, 1, "приватный ключ лежит в дереве",
                                 "даже в .gitignore он остаётся на диске: место ключа — C:\\secrets"))
                continue
            rel = os.path.relpath(polnyy, REPO).replace("\\", "/")
            if TEMPLATE.search(rel):
                continue
            # Кроме .env берём конфиги и выгрузки данных: 23.08.2026 в игноре
            # нашлись json с паролями к прокси, по одному на запись. Расширение
            # ограничиваем нарочно — иначе в обход попадёт всё дерево.
            if ENVLIKE.search(rel) or os.path.splitext(rel)[1].lower() in DANNYE_EXT:
                envy.append((rel, polnyy))

    # Секреты в .env, которые скрыты игнором. Правило про KEY=значение у стража
    # есть с самого начала, но игнорируемые файлы он не открывает — и три .env
    # из перенесённых проектов соседних проектов
    # так и жили со своими копиями ключей. Проверяем ровно то, что игнор скрыл:
    # отслеживаемые .env и без этого проходят обычным путём.
    if not envy:
        return
    skrytye = _ignoriruyemye([rel for rel, _ in envy])
    for rel, polnyy in envy:
        if rel not in skrytye:
            continue
        try:
            text = io.open(polnyy, encoding="utf-8", errors="strict").read()
        except (OSError, UnicodeDecodeError):
            continue
        for n, line in enumerate(text.splitlines(), 1):
            # По образцам тоже: ключ Anthropic или PAT Airtable в скрытом .env
            # правило «имя=длинное значение» пропускает, если энтропия ниже порога.
            for label, pat in PATTERNS:
                if pat.search(line):
                    findings.append((rel, n, label + " в файле, скрытом игнором",
                                     "значение должно приходить из X10_*"))
                    break
            m = ENVLINE.match(line)
            if m and pohozhe_na_klyuch(m.group("val")):
                findings.append((rel, n, "секрет в файле, скрытом игнором",
                                 "своя копия ключа: значение должно приходить из X10_*"))


def _ignoriruyemye(otnositelnye):
    """Какие из путей git считает игнорируемыми. Один вызов на весь список."""
    if not otnositelnye:
        return set()
    # Пути отдаём БАЙТАМИ, а не текстом. В текстовом режиме subprocess на Windows
    # переводит перевод строки в CRLF, и git получает путь с прилипшим CR —
    # такого файла нет, значит «не игнорируется». Проверено 23.08.2026: из трёх
    # путей возвращался ровно последний — тот, к которому CR не приклеился.
    stdin = (chr(10).join(otnositelnye) + chr(10)).encode("utf-8")
    out = subprocess.run(["git", "check-ignore", "--stdin"],
                         input=stdin, capture_output=True, cwd=REPO)
    stdout = out.stdout.decode("utf-8", errors="replace")
    return {x.strip().replace("\\", "/") for x in stdout.splitlines() if x.strip()}


def check_file(rel, findings, prochitano=None):
    full = os.path.join(REPO, rel)
    if not os.path.isfile(full):
        return
    parts = rel.replace("\\", "/").split("/")
    if any(p in SKIP_DIRS for p in parts) or propustit_put(rel):
        return
    ext = os.path.splitext(rel)[1].lower()

    size_mb = os.path.getsize(full) / (1024 * 1024)
    if size_mb > MAX_MB:
        findings.append((rel, 0, "файл %.0f МБ" % size_mb,
                         "жёсткий предел GitHub — 100 МБ; данные в гит не кладём"))
        return
    if ext in SKIP_EXT or size_mb > MAX_SCAN_MB:
        return

    try:
        text = io.open(full, encoding="utf-8", errors="strict").read()
    except (UnicodeDecodeError, OSError):
        return
    # Отмечаемся ровно здесь: выше все выходы — это «файл не смотрели»
    # (пропущенный каталог, двоичное расширение, слишком большой). Счётчик
    # обязан считать прочитанное, иначе правило «ноль прочитанных — ошибка»
    # опирается на число, которое растёт от пропусков.
    if prochitano is not None:
        prochitano.add(rel)

    if IMYA_SEKRETA.search(rel.replace("\\", "/")) and len(text) <= 400:
        stroki = [x.strip() for x in text.splitlines() if x.strip()]
        if len(stroki) == 1 and pohozhe_na_klyuch(stroki[0]):
            findings.append((rel, 1, "файл целиком — секрет",
                             stroki[0][:6] + "…"))

    # Свой же исходник по правилам про форму записи не проверяем: в нём лежат
    # определения образцов, а не значения.
    svoy = rel.replace("\\", "/").endswith("tools/check-secrets.py")

    for n, line in enumerate(text.splitlines(), 1):
        if len(line) > 4000:          # минифицированный бандл — не наш код
            continue

        # Запасное значение проверяем ДО списка исключений, и вот почему.
        # В ALLOW есть строка про os.environ и process.env — она гасит шум на
        # коде, который читает окружение. Но именно на таких строках и живёт
        # опасный случай: getenv("KEY", "живой ключ"). Проверь его после ALLOW —
        # и правило не сработает никогда.

        # 13.09.2026: комментарий выше обещал этот порядок, а код его не делал —
        # ALLOW с образцом process.env. гасил строку целиком, и запасное
        # значение не проверялось никогда. Защита была описана и не сделана.
        m = None if svoy else ZAPASNOYE.search(line)
        if m and pohozhe_na_klyuch(m.group("val")):
            findings.append((rel, n, "запасное значение у " + m.group("name"),
                             m.group("val")[:6] + "…"))

        mi = None if svoy else ZAPASNOYE_ILI.search(line)
        if mi and pohozhe_na_klyuch(mi.group("val")):
            findings.append((rel, n, "запасное значение у " + mi.group("name"),
                             mi.group("val")[:6] + "…"))

        # Пароль в команде mysql — тоже до ALLOW: тот гасит строку с любой
        # `$ПЕРЕМЕННОЙ` целиком (см. MYSQL_KOMANDA). Показываем три знака, а не
        # шесть: пароль бывает коротким, и шесть знаков выдали бы его почти весь.
        parol = None if svoy else mysql_parol(line)
        if parol:
            findings.append((rel, n, "пароль в команде mysql", parol[:3] + "…"))

        if is_allowed(line):
            continue
        for label, pat in PATTERNS:
            m = pat.search(line)
            if m:
                findings.append((rel, n, label, m.group(0)[:12] + "…"))
        m = HEXKEY.search(line)
        if m:
            findings.append((rel, n, "ключ в переменной с говорящим именем",
                             m.group(1)[:8] + "…"))
        else:
            para = None if svoy else hex_v_imeni(line)
            if para:
                findings.append((rel, n, "hex-ключ у " + para[0], para[1][:6] + "…"))
        m = None if svoy else KAVYCHKI.search(line)
        # `cachekey`, `sortkey` и подобные содержат KEY, но секретом не являются.
        if m and not re.search(r"(?i)cache|sort|idempot", m.group("name")) and pohozhe_na_klyuch(m.group("val")):
            findings.append((rel, n, "значение в кавычках у " + m.group("name"),
                             m.group("val")[:6] + "…"))
        m = None if svoy else PODPIS_RU.search(line)
        if m and not KOD_ILI_ZAGLUSHKA.search(m.group("val")) and pohozhe_na_klyuch(m.group("val")):
            findings.append((rel, n, "секрет после русской подписи",
                             m.group("val")[:6] + "…"))
        m = None if svoy else ZAPASNOYE.search(line)
        if m and pohozhe_na_klyuch(m.group("val")):
            findings.append((rel, n, "запасное значение у " + m.group("name"),
                             m.group("val")[:6] + "…"))

        # .env и подобные: KEY=длинное_значение.
        # В файлах-образцах (.env.example) строки KEY= — это их содержание, так что
        # правило по длине там даёт только шум. Настоящие ключи в образцах всё равно
        # поймаются выше, по образцам PATTERNS.
        # Адрес 1Password — исключение отдельной строкой, потому что здесь
        # правило НЕ спрашивает pohozhe_na_klyuch: в .env-файле любая пара
        # имя=значение раньше и была секретом по определению. С переходом на
        # 1Password это перестало быть верным — op.env целиком состоит из
        # адресов, и без исключения страж останавливает каждый такой файл.
        if ENVLIKE.search(rel) and not TEMPLATE.search(rel):
            m = ENVLINE.match(line)
            if (m and not m.group("val").startswith("<")
                    and not OP_SSYLKA.match(m.group("val"))):
                findings.append((rel, n, "значение в " + m.group("name"),
                                 m.group("val")[:6] + "…"))
        # Любое имя = случайное значение. Работает во всех файлах, включая .md:
        # ключ в примере конфигурации так же настоящий, как ключ в коде.
        if len(line) <= 400 and not TEMPLATE.search(rel):
            m = ENTROPIYA.match(line)
            if m and pohozhe_na_klyuch(m.group("val")):
                findings.append((rel, n, "случайное значение в " + m.group("name"),
                                 m.group("val")[:6] + "…"))

        # Путь в закомментированной строке — не опасен, это след истории.
        # Ключ в комментарии опасен ровно так же, как в коде: именно так у нас
        # пролежал живой токен. Поэтому послабление только для путей.
        if ext in ABS_PATH_EXT and ABS_PATH.search(line) and not COMMENT.match(line):
            findings.append((rel, n, "абсолютный путь",
                             "вынеси в переменную окружения или сделай относительным"))

    check_import_order(rel, text, findings)


# ── самопроверка: а страж всё ещё видит? ─────────────────────────────────────
#
# Зелёный ответ надо заслужить, и единственный способ — подложить заведомо
# плохое. Но подкладывать руками ненадёжно: 19.08 я трижды подряд сложил пробу
# неверно — у PAT дал 12 символов вместо 14, у токена Telegram 33 вместо 35 —
# и трижды сделал вывод «страж слеп». Страж был в порядке, неверны были пробы.
#
# Поэтому пробы лежат здесь, рядом с образцами, и правятся вместе с ними.
# Проба кладётся настоящим файлом в репозиторий и удаляется сразу: так
# проверяется весь путь, включая обработку расширений и список исключений.
_HEX32 = "9f2c4e7a1b8d0f63" + "5a0e7c3b9d164f82"

PROBY = [
    # Каждая проба склеена из кусков: собранная строка настоящая по форме,
    # но в самом файле её нет, иначе страж ругался бы на собственный исходник.
    # Длины считаются, а не набираются: набирая руками, я ошибся четыре раза.
    ("Airtable PAT", "_proba.py",
     "TOKEN = '" + "pat" + "Q7wE2rT5yU8iO1" + "." + "9f2c4e7a1b8d0f63" * 4 + "'"),
    ("Facebook-токен", "_proba.py",
     "T = '" + "EAA" + "Q7wE2rT5yU8iO1pA3sD6fG9hJ2kL5zX8cV1bN4mQ7wE" + "'"),
    ("токен Telegram-бота", "_proba.py",
     "BOT = '" + "738291046" + ":" + "AAFqWzXeCrVtByNuMiKoLpQaZsXdCfVgBhN" + "'"),
    ("AWS-ключ", "_proba.py",
     "AWS = '" + "AKIA" + "IOSFODNN7EXAMPLE" + "'"),
    ("ключ OpenAI", "_proba.py",
     "K = '" + "sk-" + "Q7wE2rT5yU8iO1pA3sD6fG9hJ2kL5zX8cV1bN4mQ" + "'"),
    ("ключ Anthropic", "_proba.py",
     "K = '" + "sk-ant-" + "api03-Q7wE2rT5yU8iO1pA3sD6fG9hJ2kL5zX8" + "'"),
    ("Slack-токен", "_proba.py",
     "S = '" + "xoxb-" + "738291046-Q7wE2rT5yU8iO1pA3sD6fG9h" + "'"),
    ("приватный ключ", "_proba.py",
     "-----BEGIN " + "RSA PRIVATE KEY-----"),
    ("случайное значение", "_proba.md",
     "sav=" + "4iXxezjOuBENxVe3y3mdfjN2pOAXi7KDzL6qVrkZ"),
    ("значение в кавычках", "_proba.py",
     'PWD = "' + "Q7wE2rT5yU8iO1pA3sD6fG9hJ2kL5zX8" + '"'),
    # Инициализатор словаря C#: имя и значение через запятую. Расширение
    # 24.08.2026, после случая с токеном в инициализаторе словаря.
    ("пара через запятую", "_proba.cs",
     '{ "api_' + 'token", "' + "Q7wE2rT5yU8iO1pA3sD6fG9hJ2kL5zX8" + '" },'),
    ("секрет после подписи", "_proba.md",
     "- **" + chr(1055) + "ароль ключа:** " + "Q7wE2rT5yU8iO1pA3sD6fG9hJ2kL5zX8"),
    ("файл целиком секрет", "_proba_password.txt",
     "Q7wE2rT5yU8iO1pA3sD6fG9hJ2kL5zX8"),
    ("запасное значение", "_proba.py",
     'K = os.getenv("RUNWARE_API_KEY", "' + "Q7wE2rT5yU8iO1pA3sD6fG9hJ2kL5zX8" + '")'),
    # Пароль прокси в адресе, элементом списка — ровно так он и лежал в
    # двенадцати файлах, мимо всех прочих правил. Пароль нарочно короткий и
    # произносимый: на длинном и случайном сработала бы энтропия, и проба
    # проверяла бы не то правило, что нужно.
    ("логин с паролем в адресе", "_proba.py",
     "    '" + "socks5://" + "GbIpV6x" + ":" + "Lk4wQ2eR7tY9uI1o" + "@"
     + "proxy.vendor.net:10949" + "',"),
    # Пароль у ключа -p клиента MySQL — ровно так он и лежал 08.10.2026:
    # 32 hex без заглавных и без имени слева. Вторая проба — с `$ПЕРЕМЕННОЙ`
    # в той же строке: ALLOW гасит такую строку целиком, и проба ловит откат
    # правила за ALLOW. Третья — длинная форма ключа.
    ("пароль в mysql -p", "_proba.md",
     "podman exec db " + "mysql" + " -u app -p'" + "9f2c4e7a1b8d0f63" * 2 + "' shop"),
    ("пароль в mysql рядом с $", "_proba.sh",
     "mysql" + "dump -h $DB_HOST -u root -p" + "Lk4wQ2eR7tY9" + " shop"),
    ("пароль в mysql --password=", "_proba.sh",
     "mariadb" + "-admin -u root --password=" + "Lk4wQ2eR7tY9" + " status"),
    # Утилиты MariaDB с дефисом — любые, не только перечисленные (09.10.2026).
    ("пароль в mariadb-binlog", "_proba.sh",
     "mariadb" + "-binlog -u root -p" + "Lk4wQ2eR7tY9" + " x"),
    ("пароль в mariadb-secure-installation", "_proba.sh",
     "mariadb" + "-secure-installation --password=" + "Lk4wQ2eR7tY9"),
    ('пароль в mysql -p"…"', "_proba.md",
     "mysql" + ' -u app -p"' + "Lk4wQ2eR7tY9" + '" shop'),
    # Спецзнаки внутри пароля — не подстановка: первая редакция правила
    # отбрасывала такое значение целиком (09.10.2026).
    ("пароль в mysql со спецзнаками", "_proba.md",
     "mysql" + " -u app -p'" + "Xk7$mQ2*pL9%vR" + "' shop"),
    # Пробы круга 2 (09.10.2026): каждая охраняет кусок, откат которого
    # самопроверка прежде не замечала.
    ("пароль в mysql: $ после цифры", "_proba.md",
     "mysql" + " -u app -p'" + "Xk7$mQ2pL9vR" + "' shop"),
    ("пароль в mysql: список аргументов", "_proba.py",
     '["mysql' + 'dump", "-u", "app", "-p' + "Lk4wQ2eR7tY9" + '", "shop"]'),
    ("пароль в mysqlbinlog", "_proba.sh",
     "mysql" + "binlog -u root -p" + "Lk4wQ2eR7tY9" + " binlog.000001"),
    # Слово-заглушка целиком, но с цифрой — пароль, а не заглушка.
    ("пароль в mysql: Password с цифрой", "_proba.md",
     "mysql" + " -u app -p'" + "Password2024" + "' shop"),
    ("пароль в mysql: фраза без цифр", "_proba.md",
     "mysql" + " -u app -p'" + "compass-river-tango-harbor" + "' shop"),
    # 32 hex у имени, где говорящее слово слито с соседним (29.12.2026).
    ("hex: свойство C#", "_proba.cs",
     "public string Client" + 'Secret { get; set; } = "' + _HEX32 + '";'),
    ("hex: свойство C#, private set", "_proba.cs",
     "public string Access" + 'Token { get; private set; } = "' + _HEX32 + '";'),
    ("hex: ClientSecret в JSON", "_proba.json",
     '  "Client' + 'Secret": "' + _HEX32 + '",'),
    ("hex: SecretKey, слово в начале", "_proba.json",
     '  "Secret' + 'Key": "' + _HEX32 + '"'),
    ("hex: пара в словаре C#", "_proba.cs",
     '{ "client' + 'Secret", "' + _HEX32 + '" },'),
    ('hex: config["…"] =', "_proba.cs",
     'config["Client' + 'Secret"] = "' + _HEX32 + '";'),
    ("hex: json внутри строки C#", "_proba.cs",
     'var s = "{\\"client' + 'Secret\\":\\"' + _HEX32 + '\\"}";'),
    ("hex: заглавными", "_proba.cs",
     "string Client" + 'Secret = "' + _HEX32.upper() + '";'),
    # Имя кончается на «ID», но это не номер: исключение Id не должно его гасить.
    ("hex: API_KEY_ANDROID", "_proba.py",
     "API_KEY_" + 'ANDROID = "' + _HEX32 + '"'),
    # Первое имя в строке исключено, второе — нет: искать надо все.
    ("hex: секрет после TokenId", "_proba.json",
     '{"Token' + 'Id": "' + _HEX32 + '", "Client' + 'Secret": "' + _HEX32 + '"}'),
    ("hex: секрет после tokenId без кавычек", "_proba.cs",
     'var c = new Cfg(tokenId: id, client' + 'Secret: "' + _HEX32 + '");'),
    ("hex: секрет рядом с tokenId", "_proba.cs",
     "var x = token" + "Id ?? client" + 'Secret ?? "' + _HEX32 + '";'),
    ("hex: 64 знака", "_proba.json",
     '  "Client' + 'Secret": "' + _HEX32 * 2 + '"'),
    ("hex: тип между именем и значением", "_proba.ts",
     "const client" + 'Secret: string | undefined = "' + _HEX32 + '";'),
    # Имена нарочно не говорящие: ловить обязан образец токена, а не правило имени.
    ("токен Asana в C#", "_proba.cs",
     'var pat = "' + "2/" + "1209384756102938/1209384756555111" + ":" + _HEX32 + '";'),
    ("токен Asana в JSON", "_proba.json",
     '  "Asana": "' + "2/" + "1209384756102938/1209384756555111" + ":" + _HEX32 + '"'),
    ("токен Asana после \\n в строке", "_proba.cs",
     'var s = "pat:' + chr(92) + "n2/" + "1209384756102938/1209384756555111" + ":" + _HEX32 + '";'),
    ("токен Asana, прежний вид", "_proba.cs",
     'var pat = "' + "1/" + "1209384756102938" + ":" + _HEX32 + '";'),
]


# Пробы наоборот: на это страж ругаться НЕ должен.
#
# Нужны потому, что ошибка в исключении незаметна с той стороны, с какой мы
# обычно смотрим: она не кричит, а молчит. Обнаруживается тем, что человек
# однажды не может закоммитить совершенно нормальный файл, — и, не поняв
# причины, отключает стража целиком.
#
# Проверяем сам образец, а не путь через файл: файл с расширением .env может
# не попасть в обход, и проба прошла бы вхолостую, ничего не проверив.
PROBY_TIHIE = [
    ("адрес 1Password",
     "op://" + "Keitaro (админка) | IM EK GG RI" + "/Keitaro API/credential"),
    ("адрес 1Password по идентификаторам",
     "op://" + "kq7wz2mfx4ravn3tjc6ypeu5hd" + "/m3xq8dtu5bwz1hkc6ns9rjyfga/hostname"),
    ("адрес 1Password с разделом",
     "op://" + "Sejf/Zapis/Razdel/credential"),
]

# А это страж обязан считать ключом даже после добавления исключения: проверяем,
# что образец `op://` не открыл дорогу чему попало.
PROBY_TIHIE_NAOBOROT = [
    ("случайный ключ рядом с исключением", "Q7wE2rT5yU8iO1pA3sD6fG9hJ2kL5zX8"),
    ("op без трёх частей", "op://" + "Q7wE2rT5yU8iO1pA3sD6fG9hJ2kL5zX8"),
]

# Команды mysql, на которых правило «пароль в команде mysql» обязано молчать:
# пароля в строке нет, а форма похожа. Каждая — случай, который правило
# могло бы поймать зря, и тогда его выключили бы первым.
PROBY_MYSQL_TIHIE = [
    # Имена переменных в пробах на подстановку — с цифрой и без слова-заглушки
    # (DB_PW2, а не DB_PASS): иначе пробу гасил бы признак заглушки, и откат
    # самого образца подстановки проходил бы незамеченным (мутанты 09.10.2026).
    ("mysql: пароль спросит сам", "mysql -u app -p shop"),
    ("mysql: пароль из переменной", 'mysqldump -u app -p"$DB_PASS" shop'),
    ("mysql: подстановка без кавычек", "mysql -u app -p${DB_PW2} shop"),
    ("mysql: ${X:-запас}", 'mysql -u app -p"${DB_PW2:-x}" shop'),
    ("mysql: сокращённое значение …", "mysql -u app -p'9f2c4e7a" + chr(8230) + "0f63' shop"),
    ("mysql: $X в кавычках", 'mysqldump -u app -p"$DB_PW2" shop'),
    ("mysql: $(…) в кавычках", 'mysqldump -u app -p"$(cat /run/db-pw2)" shop'),
    ("mysql: $env:X PowerShell", 'mysql.exe -u app -p"$env:DB_PW2" shop'),
    ("mysql: <заглушка>", "mysql -u app -p'<db-pw-2>' shop"),
    ("mysql: заглушка", "mysql -u root -pPASSWORD shop"),
    ("mysql: заглушка по-русски", "mysql -u root -p'" + chr(1087) + "ароль' shop"),
    ("mysql: порт большой P", "mysql -h db -P 3306 -u app -p shop"),
    ("mysql и find -print0", "mysql -u app -p shop | find . -print0"),
    ("ssh -p без mysql", "ssh -p 7777 root@host hostname"),
    ("mysql: %X% в cmd", "mysql -u app -p%DB_PW2% shop"),
    ("mysql: шаблон строки {x}", "f\"mysql -u app -p'{cfg.db_pw2}' shop\""),
    ("mysql: склейка строк в коде",
     'cmd = "mysqldump -u " + user + " -p" + pw + " " + db'),
    ("mysql: обозначение -pЗНАЧЕНИЕ", "mysql -u app -pЗНАЧЕНИЕ, --password=ЗНАЧЕНИЕ"),
    ("mysql: заглушка NEW_PASSWORD", "mysql -u root -pNEW_PASSWORD shop"),
    ("mysql: заглушка MySecurePassword", "mysql -u root -p'MySecurePassword' shop"),
    ("mysql: $(…) с кавычками внутри", 'mysql -u root -p"$(cat "$PW_FILE2")" shop'),
    ("mysql: склейка в PHP", 'exec("mysqldump -u root -p\'" . $db_pw2 . "\' shop");'),
    ("mysql: %(x)s в Python", "\"mysql -u app -p'%(db_pw2)s' shop\" % cfg"),
    ("mysql: {x!r}", "f\"mysql -u app -p{db_pw2!r} shop\""),
    ("mysql: $X после букв в двойных", 'mysql -u app -p"pre$DB_PW2" shop'),
    ("mysql: обратные кавычки", 'mysql -u app -p"`cat /run/db-pw2`" shop'),
    # Незакрытая — только перед командой: значение обрывается на внутренней
    # кавычке. Одиночная обратная кавычка в пароле подстановкой не считается.
    ("mysql: `cmd \"…\"` незакрытая", 'mysql -u app -p"`getsecret2 --db "$DB"`" shop'),
    ("mysql: три точки", "mysql -u app -p'9f2c4e7a...0f63' shop"),
    ("mysql: xxxxxxxx", "mysql -u app -p'xxxxxxxx' shop"),
    # ${…} с кавычкой внутри: значение обрывается на ней, и закрывающей «}» нет.
    ("mysql: ${X:-\"…\"} незакрытая", 'mysql -u app -p"${DB_PW2:-"x"}" shop'),
    # Цифра только внутри подстановки: заглушку решает остаток, а не всё значение.
    ("mysql: заглушка после подстановки", 'mysql -u app -p"${DB2}_PASSWORD_HERE" shop'),
    ("mysql: !X! в cmd", "set CMD=mysql -u app -p!DB_PW2! shop"),
    ("mysql: заглушка «секретный»", "mysql -u root -p'" + chr(1089) + "екретный' shop"),
    ("mysql: слово через дефис", "правило mysql-parol-v-komande, а у cc ключ -pedantic/-preserve"),
    ("mysql: пакет mysql-client", "apt-get install mysql-client -preserve-env"),
    ("mysql: пояснение вместо пароля", "mysql -u root -p'" + chr(1055) + "ароль от базы — в 1Password' shop"),
]

# Строки с hex, на которых страж обязан молчать ЦЕЛИКОМ: идут через check_file,
# всеми правилами разом. Имя файла значит: от расширения зависят правила.
_SHA40 = _HEX32 + "7b1d9e04"
# Склеено и здесь: целый GUID у говорящего имени gitleaks считает ключом, а он
# читает этот файл в каждом репозитории, где идёт проход (.ci-guard).
_GUID = "-".join(("9f2c4e7a", "1b8d", "0f63", "5a0e", "7c3b9d164f82"))
PROBY_FAYL_TIHIE = [
    ("хеш коммита", "_tiho.json", '  "commit": "' + _SHA40 + '",'),
    ("хеш коммита в C#", "_tiho.cs", 'public string Revision { get; set; } = "' + _SHA40 + '";'),
    ("md5 без говорящего имени", "_tiho.json", '  "md5": "' + _HEX32 + '",'),
    ("GUID у ClientSecretId", "_tiho.json",
     '  "Client' + 'SecretId": "' + _GUID + '",'),
    ("GUID у TokenEndpoint", "_tiho.cs",
     "public string Token" + 'Endpoint { get; set; } = "' + _GUID + '";'),
    ("sha512 в package-lock.json", "_tiho.json",
     '      "integrity": "sha512-' + _HEX32 + _HEX32 + '==",'),
    ("sha512 в packages.lock.json", "_tiho.json",
     '        "contentHash": "' + _HEX32 + _HEX32 + '",'),
    ("пакет с token в имени и sha", "_tiho.json",
     '    "js-tokens": { "version": "4.0.0", "sha256": "' + _HEX32 + _HEX32 + '" },'),
    ("идентификатор 1Password", "_tiho.json",
     '  "ClientSecret": "' + "kq7wz2mfx4ravn3tjc6ypeu5hd" + '",'),
    ("ClientSecret по адресу op://", "_tiho.cs",
     'public string ClientSecret { get; set; } = "op://' + 'Sejf/Asana/client_secret";'),
    ("ClientSecret пустой", "_tiho.cs", 'public string ClientSecret { get; set; } = "";'),
    ("TokenHash", "_tiho.cs", 'public string TokenHash { get; set; } = "' + _HEX32 + '";'),
    ("token_id", "_tiho.json", '  "token_id": "' + _HEX32 + '",'),
    ("tokenId", "_tiho.cs", 'var tokenId = "' + _HEX32 + '";'),
    ("sortToken", "_tiho.js", 'const sortToken = "' + _HEX32 + '";'),
    ("idempotencyToken", "_tiho.js", 'const idempotencyToken = "' + _HEX32 + '";'),
    ("хеш после max_tokens и запятой", "_tiho.py",
     'load(m, max_tokens=512, revision="' + _SHA40 + '")'),
    ("cacheTokenKey", "_tiho.js", 'const cacheTokenKey = "' + _HEX32 + '";'),
    ("PublicKeyToken", "_tiho.cs", 'var publicKeyToken = "' + _HEX32 + '";'),
    ("hex у другого имени в строке", "_tiho.json",
     '{"tokenType": "x", "etag": "' + _HEX32 + '"}'),
    ("hex у другого атрибута XML", "_tiho.xml", '<add accessToken="x" hash="' + _HEX32 + '" />'),
    ("hex в следующем операторе", "_tiho.cs",
     'Save(botTokens); var etag = "' + _HEX32 + '";'),
    ("ссылка на задачу Asana", "_tiho.cs",
     'var url = "https://app.asana.com/0/1209384756102938/1209384756555111";'),
    ("дата и md5 через двоеточие", "_tiho.json", '  "k": "12/29/2026:' + _HEX32 + '",'),
]


def proba_imya_ne_ascii():
    """Доходит ли до стража файл с трудным именем: вне ASCII и с пробелом.

    Отдельной пробой, а не строкой в PROBY: те зовут check_file по уже готовому
    имени и проходят МИМО перечисления, а дефект сидел именно в нём. До 19.09
    git отдавал такое имя экранированным, файл молча не открывался, и страж
    отвечал «чисто», ни разу не заглянув внутрь.

    Опыт ставится в своём временном репозитории: трогать рабочий нельзя, а без
    git перечисление не воспроизвести.
    """
    import tempfile
    kljuch = "Q7wE2rT5yU8iO1pA3sD6fG9hJ2kL5zX8"
    with tempfile.TemporaryDirectory() as vremenny:
        def g(*a):
            return subprocess.run(["git"] + list(a), cwd=vremenny,
                                  capture_output=True, text=True)
        g("init", "-q", ".")
        g("config", "user.email", "proba@proba")
        g("config", "user.name", "proba")
        # Ведущий пробел в имени — отдельный случай: до 19.09 его съедала
        # обрезка .strip(), и файл выпадал из проверки так же тихо, как
        # кириллический.
        for imya in ("latinskoe.py", "кириллическое.py", " probel-vperedi.py"):
            io.open(os.path.join(vremenny, imya), "w", encoding="utf-8").write(
                'TOKEN = "' + kljuch + '"' + chr(10))
        g("add", "-A")
        # Зовём БОЕВУЮ точку входа iter_files, а не git и не _imena_ot_git с
        # выписанными руками аргументами. Иначе проба сторожит не тот путь,
        # которым ходит страж: первая редакция спрашивала git напрямую и
        # пропускала мутанта с .strip(), вторая задавала -z сама и пропускала
        # мутанта, убравшего -z из боевого вызова. Оба поймано контролем
        # 19.09.2026 — проба, не ловящая отката, хуже отсутствующей.
        global REPO
        prezhniy = REPO
        REPO = vremenny
        try:
            imena = list(iter_files("staged", None))
        finally:
            REPO = prezhniy
        # Имя должно вернуться читаемым, а не в виде \320\272...
        ne_ascii = [i for i in imena if any(ord(c) > 127 for c in i)]
        s_probelom = [i for i in imena if i.startswith(" ")]
        return len(imena) == 3 and len(ne_ascii) == 1 and len(s_probelom) == 1


def samoproverka():
    """Каждый образец проверяется на им же построенной пробе."""
    print()
    print("  Самопроверка стража")
    print("  " + "-" * 56)
    provaleno = []
    # Счёт выполненных проб, а не длин списков: «все N проб сошлись» печаталось
    # бы и тогда, когда целый цикл проб выпал из прогона (мутант тестировщика,
    # 09.10.2026 — снятый цикл PROBY_MYSQL_TIHIE давал зелёный).
    provereno = 0
    # У каждой пробы своё имя. С общим именем проверка мигала: удаление файла
    # на Windows под антивирусом происходит не сразу, и следующая проба не могла
    # занять то же имя — PermissionError валил весь прогон примерно раз из шести.
    for nomer, (imya, fayl, soderzhimoe) in enumerate(PROBY, 1):
        provereno += 1
        koren_imeni, rasshirenie = os.path.splitext(fayl)
        fayl = "%s%d%s" % (koren_imeni, nomer, rasshirenie)
        polnyy = os.path.join(REPO, fayl)
        io.open(polnyy, "w", encoding="utf-8", newline="").write(soderzhimoe + chr(10))
        try:
            findings = []
            check_file(fayl, findings)
            # Пробу могло не прочитаться: файл только что создан, и его успевает
            # подхватить антивирус или редактор. Тогда findings пуст не потому,
            # что образец слеп. Отличаем одно от другого явно, иначе проверка
            # кричит зря — а кричащую зря отключают.
            chitaetsya = True
            try:
                io.open(polnyy, encoding="utf-8").read()
            except OSError:
                chitaetsya = False
        finally:
            os.remove(polnyy)
        if not chitaetsya:
            print("  %-24s проба не прочиталась, повтори запуск" % imya)
            provaleno.append(imya + " (проба не прочиталась)")
            continue
        poyman = bool(findings)
        print("  %-24s %s" % (imya, "видит" if poyman else "НЕ ВИДИТ"))
        if not poyman:
            provaleno.append(imya)
    # Пробы наоборот: исключения не должны ослеплять стража и не должны
    # мешать нормальным файлам.
    print()
    for imya, val in PROBY_TIHIE:
        provereno += 1
        molchit = not pohozhe_na_klyuch(val)
        print("  %-38s %s" % (imya, "молчит" if molchit else "РУГАЕТСЯ ЗРЯ"))
        if not molchit:
            provaleno.append(imya + " (ругается зря)")
    for imya, val in PROBY_TIHIE_NAOBOROT:
        provereno += 1
        vidit = pohozhe_na_klyuch(val)
        print("  %-38s %s" % (imya, "видит" if vidit else "НЕ ВИДИТ"))
        if not vidit:
            provaleno.append(imya + " (исключение прорезало дыру)")
    for imya, stroka in PROBY_MYSQL_TIHIE:
        provereno += 1
        molchit = mysql_parol(stroka) is None
        print("  %-38s %s" % (imya, "молчит" if molchit else "РУГАЕТСЯ ЗРЯ"))
        if not molchit:
            provaleno.append(imya + " (ругается зря)")

    for nomer, (imya, fayl, stroka) in enumerate(PROBY_FAYL_TIHIE, 1):
        provereno += 1
        koren_imeni, rasshirenie = os.path.splitext(fayl)
        fayl = "%s%d%s" % (koren_imeni, nomer, rasshirenie)
        polnyy = os.path.join(REPO, fayl)
        io.open(polnyy, "w", encoding="utf-8", newline="").write(stroka + chr(10))
        findings, prochitano = [], set()
        try:
            check_file(fayl, findings, prochitano)
        finally:
            os.remove(polnyy)
        # Непрочитанная проба молчит по другой причине — это не «молчит».
        itog = "РУГАЕТСЯ ЗРЯ" if findings else "молчит" if prochitano else "НЕ ПРОЧИТАНА"
        print("  %-38s %s" % (imya, itog))
        if itog != "молчит":
            provaleno.append("%s (%s)" % (imya, itog.lower()))

    # Перечисление: доходит ли до стража файл с именем вне ASCII.
    doshlo = proba_imya_ne_ascii()
    provereno += 1
    print("  %-38s %s" % ("трудное имя в перечислении",
                          "доходит" if doshlo else "НЕ ДОХОДИТ"))
    if not doshlo:
        provaleno.append("трудное имя (файл не попадает в обход)")

    vsego = (len(PROBY) + len(PROBY_TIHIE) + len(PROBY_TIHIE_NAOBOROT)
             + len(PROBY_MYSQL_TIHIE) + len(PROBY_FAYL_TIHIE) + 1)
    if provereno != vsego:
        provaleno.append("выполнено проб %d из %d — часть выпала из прогона" % (provereno, vsego))
    print()
    if provaleno:
        print("  ОСТАНОВЛЕНО: не сошлось %d проб из %d:"
              % (len(provaleno), vsego))
        for imya in provaleno:
            print("      " + imya)
        return 1
    print("  все %d проб сошлись" % vsego)
    return 0

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--staged", action="store_true")
    ap.add_argument("--all", action="store_true")
    ap.add_argument("--samoproverka", action="store_true")
    ap.add_argument("--koren", help="корень проверяемого репозитория")
    ap.add_argument("files", nargs="*")
    a = ap.parse_args()
    if a.samoproverka:
        return samoproverka()
    mode = "staged" if a.staged else "all"

    findings = []
    spisok = list(iter_files(mode, a.files))
    prochitano = set()
    for rel in spisok:
        check_file(rel, findings, prochitano)
    if mode == "all" and not a.files:
        klyuchi_v_dereve(findings)

    skolko = len(spisok)
    print("  сторож: корень %s, файлов %d, прочитано %d"
          % (REPO, skolko, len(prochitano)))

    # Ноль файлов — это «ничего не проверено», а не «всё хорошо». Свод proverki
    # про это и написан, а сторож сам нарушал правило: 05.09.2026 он ответил
    # «чисто» на каталоге в облачном диске, не прочитав ни одного файла.
    #
    # Кроме одного случая: при проверке ПОДГОТОВЛЕННОГО к коммиту ноль означает
    # «коммитить нечего», и об этом скажет сам git. 07.09.2026 правило дало тут
    # ложное срабатывание: правка не применилась, индекс остался пуст, и хук
    # отказал сообщением про недоступный путь. Ложная тревога опаснее молчания —
    # она учит не доверять и настоящей.
    if skolko == 0 and mode == "staged":
        print("  подготовленных файлов нет — коммитить нечего, это не ошибка")
        return 0

    if skolko == 0:
        print("")
        print("  ОСТАНОВЛЕНО: не прочитано ни одного файла — проверять было нечего.")
        print("  Это не «чисто». Причины бывают такие:")
        print("    - каталог не репозиторий, а ключ --all не передан;")
        print("    - путь не существует или недоступен;")
        print("    - всё содержимое отсечено игнором.")
        print("")
        return 1

    # Найдено много, прочитано ноль — это тоже «ничего не проверено», и до
    # 07.09.2026 сторож отвечал на такое «чисто». Нашло направление свифтбар:
    # на репозитории с единственным файлом в пропускаемом bin/Debug счётчик
    # показывал 1, а прочитан был ноль.
    if len(prochitano) == 0 and mode == "all":
        print("")
        print("  ОСТАНОВЛЕНО: файлов %d, а прочитан ноль." % skolko)
        print("  Это не «чисто»: всё содержимое отсечено расширением или путём.")
        print("")
        return 1

    if not findings:
        print("check-secrets: чисто")
        return 0

    print("")
    print("  ОСТАНОВЛЕНО: похоже на секрет или на то, чему не место в гите")
    print("")
    cur = None
    for rel, line, label, extra in findings:
        if rel != cur:
            print("  %s" % rel)
            cur = rel
        where = ":%d" % line if line else ""
        print("      %s%s  %s  %s" % (label, where, "—", extra))
    print("")
    print("  Ключи выносим в C:\\secrets\\x10.env и читаем из окружения.")
    print("  Для Airtable-скриптов — input.secret(), окружения там нет.")
    print("  Подробности — в документе проекта о хранении секретов.")
    print("")
    print("  Если это ложное срабатывание — допиши правило в ALLOW")
    print("  в tools/check-secrets.py и объясни в коммите, почему безопасно.")
    print("")
    return 1


if __name__ == "__main__":
    sys.exit(main())
