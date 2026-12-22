#!/bin/bash
# Тихий запуск неинтерактивной операции. INSTALL_VERBOSE=1 — полный вывод.
# Рабочая команда остаётся на переднем плане; отдельный процесс только рисует спиннер.
run_with_progress() (
    trap - EXIT ERR
    progress_label=$1; shift
    progress_start=$SECONDS
    progress_log=''
    progress_pid=''
    progress_finish() {
        progress_rc=$?
        trap - EXIT INT TERM HUP
        if [[ -n $progress_pid ]]; then
            kill "$progress_pid" 2>/dev/null || :
            wait "$progress_pid" 2>/dev/null || :
            printf '\r\033[K'
        fi
        if ((progress_rc == 0)); then
            printf '[OK] %s (%s с)\n' "$progress_label" "$((SECONDS-progress_start))"
        else
            printf '[ERROR] %s (код %s)\n' "$progress_label" "$progress_rc" >&2
            [[ -z $progress_log ]] || cat -- "$progress_log" >&2 || :
        fi
        [[ -z $progress_log ]] || rm -f -- "$progress_log" || :
        exit "$progress_rc"
    }
    trap progress_finish EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    trap 'exit 129' HUP
    if [[ ${INSTALL_VERBOSE:-0} == 1 || ${SNOWY_INSTALL_VERBOSE:-0} == 1 ]] || ! progress_log=$(mktemp "${TMPDIR:-/tmp}/installer-progress.XXXXXXXX"); then
        printf '[INFO] %s...\n' "$progress_label"
        "$@" || exit "$?"
        exit 0
    fi
    if [[ -t 1 && ${TERM:-dumb} != dumb && -z ${NO_COLOR+x} ]]; then
        progress_parent=$BASHPID
        (
            trap - EXIT ERR
            trap 'exit 0' INT TERM HUP
            frames=('⠋' '⠙' '⠹' '⠸' '⠼' '⠴' '⠦' '⠧' '⠇' '⠏')
            i=0
            while kill -0 "$progress_parent" 2>/dev/null; do
                elapsed=$((SECONDS-progress_start))
                printf '\r\033[K\033[0;36m%s\033[0m %s [%02d:%02d]' "${frames[i]}" "$progress_label" "$((elapsed/60))" "$((elapsed%60))"
                i=$(((i+1)%${#frames[@]}))
                sleep 0.12
            done
        ) &
        progress_pid=$!
    else
        printf '[INFO] %s...\n' "$progress_label"
    fi
    "$@" > "$progress_log" 2>&1 || exit "$?"
    exit 0
)

# Главное меню: только при интерактивном запуске без аргументов.
if [[ $# == 0 && -t 0 ]]; then
    if [[ -t 1 && ${TERM:-dumb} != dumb && -z ${NO_COLOR+x} ]]; then
        printf '\033[1;36m%s\n%s\033[0m\n%s\n\033[1;36m%s\033[0m\n\n' '━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━' 'TORGuardInstaller' 'Фильтрация публичных узлов Tor' '━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━'
    else
        printf '%s\n' '━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━' 'TORGuardInstaller' 'Фильтрация публичных узлов Tor' '━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━' ''
    fi
    printf '%s\n' '  1. Установить / обновить' '  2. Удалить' '  0. Выход'
    read -r -p 'Выберите действие [0–2]: ' _ui_action || exit 1
    case "$_ui_action" in 1) ;; 2) set -- --uninstall ;; 0) exit 0 ;; *) printf '[ERROR] Неверный выбор.\n' >&2; exit 2 ;; esac
    unset _ui_action
fi
# TORGuard: защита IPv4/IPv6 на ipset с интеграцией UFW или iptables RAW.
# Установщик на Bash; обработка списков и транзакций через стандартную библиотеку Python 3.
set -euo pipefail
export LC_ALL=C PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
if [[ $# != 0 && ( $# != 1 || $1 != --uninstall ) ]]; then echo 'Использование: TORGuardInstaller.sh [--uninstall]' >&2; exit 2; fi
if [[ $EUID -ne 0 ]]; then echo 'Запустите от имени root.' >&2; exit 1; fi
if [[ ! -x /usr/bin/python3 && ${1:-} != --uninstall ]]; then
    DEBIAN_FRONTEND=noninteractive run_with_progress 'Обновление индексов APT' apt-get update -qq && DEBIAN_FRONTEND=noninteractive run_with_progress 'Установка Python 3' apt-get install -y --no-install-recommends python3 || exit 1
fi
[[ -x /usr/bin/python3 ]] || { echo 'Требуется системный python3 (Ubuntu/Debian).' >&2; exit 1; }
umask 077
work=$(mktemp -d) || exit 1
trap 'rm -rf -- "$work"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
cat > "$work/core.py" <<'TORGUARD_INSTALL_PY'
import contextlib
import datetime
import fcntl
import hashlib
import ipaddress
import json
import os
import re
import shlex
import signal
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path

os.environ['PATH']='/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin'
CONF_DIR=Path('/etc/torguard')
STATE=Path('/var/lib/torguard')
UPDATER=Path('/usr/local/bin/update-tor-list.sh')
UNIT=Path('/etc/systemd/system')
CONF=CONF_DIR/'torguard.conf'
CURRENT=STATE/'current.json'
LEGACY=STATE/'ipsets.save'
LOCK=Path('/run/torguard.lock')
LOG=Path('/var/log/tor_block_update.log')
ROTATE=Path('/etc/logrotate.d/tor-guard')
SETS={4:'tor_v4',6:'tor_v6'}
OLD={4:'tor_ips',6:'tor_ips6'}
CHAIN='TORGUARD-BLOCK'
MARK_BEGIN='# --- TOR-IPSet: begin ---'
MARK_END='# --- TOR-IPSet: end ---'
UNITS=['tor-ipset.service','tor-rules.service','tor-rules.timer','tor-update.service']
MAX=100000
ONIONOO='https://onionoo.torproject.org/summary?running=true&type=relay'
BULK='https://check.torproject.org/torbulkexitlist'
LIMIT=16*1024*1024


def log(level, msg):
    if len(sys.argv)>1 and sys.argv[1] in ('install','--uninstall'):
        level={'SUCCESS':'OK','WARNING':'WARN'}.get(level,level)
        colors={'INFO':'36','OK':'32','WARN':'33','ERROR':'31'}
        stream=sys.stderr if level in ('WARN','ERROR') else sys.stdout
        color=colors.get(level,'36')
        colored=stream.isatty() and os.environ.get('TERM','dumb')!='dumb' and 'NO_COLOR' not in os.environ
        prefix=f'\033[1;{color}m[{level}]\033[0m' if colored else f'[{level}]'
        print(f'{prefix} {msg}',file=stream,flush=True)
        return
    print(f'{datetime.datetime.now():%Y-%m-%d %H:%M:%S} [{level}] {msg}', flush=True)


# В режиме установки анимируем только неинтерактивные вызовы.
# Плановые обновления и удаление сохраняют прежний формат журнала.
@contextlib.contextmanager
def install_progress(label):
    import threading
    import itertools
    verbose = os.environ.get('INSTALL_VERBOSE') == '1' or os.environ.get('SNOWY_INSTALL_VERBOSE') == '1'
    animate = sys.stdout.isatty() and os.environ.get('TERM', 'dumb') != 'dumb' and 'NO_COLOR' not in os.environ and not verbose
    stopped = threading.Event()
    started = time.monotonic()
    def spin():
        for frame in itertools.cycle('⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏'):
            if stopped.is_set(): return
            elapsed = int(time.monotonic() - started)
            print(f'\r\033[K\033[0;36m{frame}\033[0m {label} [{elapsed//60:02d}:{elapsed%60:02d}]', end='', flush=True)
            if stopped.wait(0.12): return
    worker = None
    if animate:
        worker = threading.Thread(target=spin, daemon=True)
        worker.start()
    else:
        print(f'[INFO] {label}...', flush=True)
    success = False
    try:
        yield
        success = True
    finally:
        stopped.set()
        if worker is not None:
            worker.join()
            print('\r\033[K', end='', flush=True)
        print(f'[{"OK" if success else "ERROR"}] {label} ({int(time.monotonic()-started)} с)', flush=True)

def run(*args, data=None, check=True, timeout=90):
    label = None
    if args[0] == 'apt-get':
        label = 'Обновление индексов APT' if args[1] == 'update' else 'Установка зависимостей'
    elif args[0] == 'curl': label = 'Загрузка списка адресов'
    elif args[:2] == ('systemctl', 'daemon-reload'): label = 'Обновление systemd'
    elif args[:2] == ('systemctl', 'enable'): label = 'Включение службы'
    installing = len(sys.argv) > 1 and sys.argv[1] == 'install'
    p = None
    try:
        with install_progress(label) if installing and label and check else contextlib.nullcontext():
            p = subprocess.run([str(x) for x in args], input=data, text=True, capture_output=True, timeout=timeout, env={**os.environ,'LC_ALL':'C','DEBIAN_FRONTEND':'noninteractive'})
            if check and p.returncode:
                raise RuntimeError(f'{args[0]} {args[1] if len(args)>1 else ""}: {p.stderr.strip() or p.stdout.strip() or p.returncode}')
            return p
    finally:
        if p is not None and installing and args[0] == 'apt-get' and (p.returncode or os.environ.get('INSTALL_VERBOSE') == '1' or os.environ.get('SNOWY_INSTALL_VERBOSE') == '1'):
            if p.stdout: print(p.stdout, end='', flush=True)
            if p.stderr: print(p.stderr, end='', file=sys.stderr, flush=True)


def safe(p):
    p=Path(p)
    for parent in p.parents:
        if parent.is_symlink():
            # Не разрешаем символические ссылки в административных путях.
            raise RuntimeError(f'Символическая ссылка в пути: {parent}')
    if p.is_symlink() or (p.exists() and (not p.is_file() or p.stat().st_nlink != 1 or p.stat().st_uid != 0 or p.stat().st_mode & 0o022)):
        raise RuntimeError(f'Небезопасный файл: {p}')
    return p


def atomic(p, data, mode=None):
    p=safe(p)
    if isinstance(data,str): data=data.encode()
    if p.exists() and p.read_bytes()==data and (mode is None or stat.S_IMODE(p.stat().st_mode)==mode): return False
    st=p.stat() if p.exists() else None
    fd,tmp=tempfile.mkstemp(prefix='.'+p.name+'.',dir=p.parent)
    try:
        with os.fdopen(fd,'wb') as f:
            if st: os.fchown(f.fileno(),st.st_uid,st.st_gid)
            os.fchmod(f.fileno(), mode if mode is not None else (stat.S_IMODE(st.st_mode) if st else 0o600))
            f.write(data); f.flush(); os.fsync(f.fileno())
        safe(p); os.replace(tmp,p)
        dfd=os.open(p.parent,os.O_DIRECTORY)
        try: os.fsync(dfd)
        finally: os.close(dfd)
    finally:
        if os.path.exists(tmp): os.unlink(tmp)
    return True


def ensure_dir(p):
    if p.is_symlink() or any(q.is_symlink() for q in p.parents): raise RuntimeError(f'Небезопасный каталог: {p}')
    p.mkdir(mode=0o700,parents=True,exist_ok=True)
    if not p.is_dir() or p.stat().st_uid!=0 or p.stat().st_mode & 0o022: raise RuntimeError(f'Небезопасный каталог: {p}')
    p.chmod(0o700)


@contextlib.contextmanager
def lock(wait):
    fd=os.open(LOCK,os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW,0o600)
    try:
        s=os.fstat(fd)
        if not stat.S_ISREG(s.st_mode) or s.st_nlink!=1 or s.st_uid!=0 or s.st_mode & 0o022: raise RuntimeError('Небезопасный lock-файл')
        until=time.monotonic()+wait
        while True:
            try: fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB); break
            except BlockingIOError:
                if time.monotonic()>=until: raise RuntimeError('Другой экземпляр TORGuard выполняется')
                time.sleep(.2)
        yield
    finally: os.close(fd)


def config():
    # Старые конфиги содержат простые значения; не исполняем их как shell.
    values={}
    for line in safe(CONF).read_text().splitlines():
        if not line.strip() or line.lstrip().startswith('#'): continue
        m=re.fullmatch(r'(MODE|EXIT_ONLY|MIN_ENTRIES)=(.*)',line)
        if not m or m[1] in values: raise ValueError('Некорректная конфигурация TORGuard')
        a=shlex.split(m[2]);
        if len(a)!=1: raise ValueError('Некорректное значение конфигурации')
        values[m[1]]=a[0]
    if values.get('MODE') not in ('ufw','iptables') or values.get('EXIT_ONLY') not in ('0','1'):
        raise ValueError('Некорректный MODE/EXIT_ONLY')
    minimum=values.get('MIN_ENTRIES','100')
    if not re.fullmatch(r'[1-9][0-9]{0,5}',minimum) or int(minimum)>MAX: raise ValueError('Некорректный MIN_ENTRIES')
    return {'mode':values['MODE'],'exit':int(values['EXIT_ONLY']),'min4':int(minimum)}


def public_ip(s):
    if not isinstance(s,str) or '%' in s: raise ValueError('Некорректный адрес Tor')
    # В summary адреса без портов; старые форматы с портом также поддерживаем.
    try: a=ipaddress.ip_address(s)
    except ValueError:
        m=re.fullmatch(r'\[([^\]]+)\](?::([0-9]{1,5}))?|([0-9.]+):([0-9]{1,5})',s)
        if not m: raise ValueError(f'Некорректный адрес Tor: {s!r}')
        port=m[2] or m[4]
        if port and not 1<=int(port)<=65535: raise ValueError('Некорректный порт')
        a=ipaddress.ip_address(m[1] or m[3])
    if isinstance(a,ipaddress.IPv6Address) and a.ipv4_mapped: a=a.ipv4_mapped
    if not a.is_global or a.is_multicast or a.is_reserved or a.is_loopback or a.is_link_local or a.is_unspecified or getattr(a,'is_site_local',False):
        raise ValueError(f'Непубличный адрес Tor: {a}')
    return a


def parse_onionoo(raw,now=None,stale=False):
    now=time.time() if now is None else now
    if len(raw.encode())>LIMIT: raise ValueError('Слишком большой ответ Onionoo')
    obj=json.loads(raw)
    if not isinstance(obj,dict) or not isinstance(obj.get('version'),str) or not isinstance(obj.get('relays'),list): raise ValueError('Неверная структура Onionoo')
    if obj.get('relays_skipped',0)!=0 or obj.get('relays_truncated',0)!=0: raise ValueError('Неполный ответ Onionoo')
    ts=datetime.datetime.strptime(obj['relays_published'],'%Y-%m-%d %H:%M:%S').replace(tzinfo=datetime.timezone.utc).timestamp()
    if ts>now+900 or (not stale and now-ts>12*3600): raise ValueError('Консенсус Onionoo устарел или имеет неверную дату')
    out={4:set(),6:set()}; fingerprints=set()
    for relay in obj['relays']:
        if not isinstance(relay,dict) or relay.get('r') is not True or not isinstance(relay.get('a'),list) or not relay['a'] or not re.fullmatch(r'[A-Fa-f0-9]{40}',str(relay.get('f',''))): raise ValueError('Некорректное реле Onionoo')
        if relay['f'].upper() in fingerprints: raise ValueError('Повторяющийся fingerprint Onionoo')
        fingerprints.add(relay['f'].upper())
        for s in relay['a']:
            a=public_ip(s); out[a.version].add(str(a))
    return out,int(ts)


def parse_bulk(raw):
    if len(raw.encode())>LIMIT: raise ValueError('Слишком большой Bulk Exit List')
    out=set()
    for line in raw.splitlines():
        s=line.strip()
        if not s or s.startswith('#'): continue
        # Bulk Exit List содержит по одному IPv4 на строку.
        a=ipaddress.IPv4Address(s)
        if public_ip(str(a)).version!=4: raise ValueError('Неверный Bulk Exit List')
        out.add(str(a))
    if not 10<=len(out)<=MAX: raise ValueError(f'Недопустимый размер Bulk Exit List: {len(out)}')
    return out


def canonical_json(obj): return json.dumps(obj,sort_keys=True,ensure_ascii=False,separators=(',',':'))
def digest(obj): return hashlib.sha256(canonical_json(obj).encode()).hexdigest()


def bundle_targets(obj,cfg=None,stale=True):
    if not isinstance(obj,dict) or obj.get('schema')!=2 or type(obj.get('exit')) is not int or obj['exit'] not in (0,1): raise ValueError('Неверный снимок TORGuard')
    if cfg and obj['exit']!=cfg['exit']: raise ValueError('Режим снимка не совпадает с конфигурацией')
    if type(obj.get('checked_at')) is not int or not 0<obj['checked_at']<=time.time()+900: raise ValueError('Неверная дата снимка')
    if obj.get('sha256')!=digest(obj['feeds']): raise ValueError('Контрольная сумма снимка не совпадает')
    feeds=obj['feeds']; required={'onionoo','bulk'} if obj['exit'] else {'onionoo'}
    if set(feeds)!=required: raise ValueError('Неполный снимок источников')
    for f in feeds.values():
        if not isinstance(f,dict) or not isinstance(f.get('raw'),str) or not isinstance(f.get('modified',''),str): raise ValueError('Неверные данные источника')
    out,ts=parse_onionoo(feeds['onionoo']['raw'],stale=stale)
    # Проверяем Onionoo независимо от дополнительной ленты, чтобы Bulk не скрывал обрезанный ответ.
    if len(out[4])<(cfg['min4'] if cfg else 1) or not out[6]: raise ValueError('Недостаточно адресов Onionoo')
    if obj['exit']: out[4]|=parse_bulk(feeds['bulk']['raw'])
    if any(len(out[v])>MAX for v in (4,6)): raise ValueError('Превышен размер ipset')
    return out,ts


def read_bundle():
    if not safe(CURRENT).exists(): return None
    if CURRENT.stat().st_size>4*LIMIT: raise ValueError('Слишком большой снимок')
    obj=json.loads(CURRENT.read_text()); bundle_targets(obj); return obj


def fetch(url,old=None):
    # Условный запрос только для того же источника и режима; 304 допустим лишь при наличии проверенного тела.
    with tempfile.TemporaryDirectory(prefix='torguard-http-') as d:
        body=Path(d)/'body'; headers=Path(d)/'headers'
        args=['curl','-fsSL','--compressed','--proto','=https','--proto-redir','=https','--connect-timeout','15','--max-time','60','--max-filesize',str(LIMIT),'-A','TORGuard/2.0','-D',headers,'-o',body,'-w','%{http_code}']
        modified=(old or {}).get('modified','')
        if modified and re.fullmatch(r'[A-Za-z0-9 ,:+-]{1,80}',modified): args+=['-H','If-Modified-Since: '+modified]
        status=run(*args,url,timeout=75).stdout.strip()
        if status=='304' and old: return old.copy()
        if status!='200' or not body.is_file() or not 0<body.stat().st_size<=LIMIT: raise RuntimeError(f'Некорректный HTTP-ответ: {status}')
        # После перенаправлений используем только заголовки конечного ответа.
        last=headers.read_text(errors='replace').replace('\r\n','\n').strip().split('\n\n')[-1]
        m=re.search(r'^Last-Modified:\s*([^\n]+)$',last,re.I|re.M)
        return {'raw':body.read_text(),'modified':m[1].strip() if m else ''}


def download(cfg,old):
    prior=old if old and old['exit']==cfg['exit'] else None
    now=int(time.time()); attempt=STATE/f'last-attempt.{cfg["exit"]}'
    if safe(attempt).exists():
        last=int(attempt.read_text().strip())
        if now-last<3600:
            if not prior: raise RuntimeError('Повторная загрузка этого режима разрешена через час; снимка нет')
            bundle_targets(prior,cfg,stale=False); log('INFO','Загрузка пропущена: интервал 3600 секунд'); return prior
    atomic(attempt,str(now)+'\n')
    prev=prior['feeds'] if prior else {}
    feeds={'onionoo':fetch(ONIONOO+('&flag=Exit' if cfg['exit'] else ''),prev.get('onionoo'))}
    if cfg['exit']: feeds['bulk']=fetch(BULK,prev.get('bulk'))
    obj={'schema':2,'exit':cfg['exit'],'checked_at':now,'feeds':feeds,'sha256':digest(feeds)}
    new,ts=bundle_targets(obj,cfg,stale=False)
    if prior:
        before,oldts=bundle_targets(prior,cfg)
        if ts<oldts: raise ValueError('Консенсус старее предыдущего')
        # Проверяем и объединённые списки, и исходные ленты отдельно.
        oldo,_=parse_onionoo(prev['onionoo']['raw'],stale=True); newo,_=parse_onionoo(feeds['onionoo']['raw'],stale=True)
        for v in (4,6):
            if len(new[v])*2<len(before[v]) or len(newo[v])*2<len(oldo[v]): raise ValueError(f'IPv{v}: список сократился более чем вдвое')
        if cfg['exit'] and len(parse_bulk(feeds['bulk']['raw']))*2<len(parse_bulk(prev['bulk']['raw'])): raise ValueError('Bulk Exit List сократился более чем вдвое')
    return obj


def family(k): return int(str(k)[-1])
def set_type(k): return 'hash:ip'
def parse_set(text,k,name=None):
    name=name or SETS[k]; out=set(); created=False
    for line in text.splitlines():
        a=shlex.split(line)
        if not a: continue
        if a[:2]==['create',name]:
            if created or a[2:3]!=[set_type(k)] or 'family' not in a or a[a.index('family')+1]!=('inet' if family(k)==4 else 'inet6') or any(x in a for x in ('timeout','counters','comment','skbinfo','netmask','bitmask')): raise ValueError(f'Несовместимый тип ipset {name}')
            created=True
        elif a[:2]==['add',name] and len(a)==3 and created:
            n=ipaddress.ip_address(a[2])
            if n.version!=family(k): raise ValueError(f'Неверное семейство {name}')
            out.add(str(n))
        else: raise ValueError(f'Неизвестная запись ipset {name}')
    if not created: raise ValueError(f'Отсутствует create {name}')
    return out


def names(): return set(run('ipset','list','-n').stdout.splitlines())
def live_sets():
    have=names(); return {k:parse_set(run('ipset','save',n).stdout,k) if n in have else None for k,n in SETS.items()}
def create(n,k):
    run('ipset','create',n,set_type(k),'family','inet' if family(k)==4 else 'inet6','hashsize','1024','maxelem',MAX)


@contextlib.contextmanager
def set_transaction(target):
    # Сначала готовим ВСЕ временные наборы; старые содержатся в них до фиксации файлов/правил.
    old=live_sets(); temps={}; swapped=[]; created=[]; preserve=set()
    try:
        for k in SETS:
            if old[k] is None: create(SETS[k],k); created.append(k)
            if old[k]==target[k] or old[k] is None and not target[k]: continue
            t=f'tg{family(k)}_{os.getpid()}_{os.urandom(3).hex()}'
            create(t,k); temps[k]=t
            if target[k]: run('ipset','restore',data=''.join(f'add {t} {x}\n' for x in sorted(target[k])))
            if parse_set(run('ipset','save',t).stdout,k,t)!=target[k]: raise RuntimeError(f'Не подтверждён временный набор {t}')
        for k in (4,6):
            if k in temps: run('ipset','swap',temps[k],SETS[k]); swapped.append(k)
        if live_sets()!=target: raise RuntimeError('Проверка содержимого ipset не пройдена')
        yield
    except BaseException:
        for k in reversed(swapped):
            try: run('ipset','swap',temps[k],SETS[k])
            except Exception as e: preserve.add(temps[k]); log('ERROR',f'Откат {SETS[k]} не удался: {e}; старый набор {temps[k]} сохранён')
        for k in reversed(created):
            try: run('ipset','destroy',SETS[k])
            except Exception as e: log('ERROR',f'Не удалён новый набор {SETS[k]}: {e}')
        raise
    finally:
        for t in temps.values():
            if t not in preserve:
                try: run('ipset','destroy',t)
                except Exception as e: log('WARNING',f'Не удалён временный набор {t}: {e}')


def legacy_lists(cfg):
    mode=STATE/'exit_only'
    if not safe(LEGACY).exists() or not safe(mode).exists() or mode.read_text().strip()!=str(cfg['exit']): raise RuntimeError('Нет согласованного снимка TORGuard')
    rows=LEGACY.read_text().splitlines(); out={}
    for v in (4,6):
        text='\n'.join(l for l in rows if l.split()[:2] in (['create',SETS[v]],['add',SETS[v]]))
        out[v]=parse_set(text,v)
        if any(str(public_ip(x))!=x for x in out[v]): raise ValueError('Неверный адрес старого снимка')
    if not out[4]: raise ValueError('Старый снимок пуст')
    log('WARNING','Используется старый снимок; актуальность и полнота IPv6 не подтверждены')
    return out

# Правила принадлежат только TORGuard; неизвестные ссылки не удаляем.
def hooks(v,table):
    if table=='raw': return ('PREROUTING','OUTPUT')
    prefix='ufw-before-' if v==4 else 'ufw6-before-'
    return tuple(prefix+x for x in ('input','output','forward'))
def drop(n,direction='src'): return ['-m','set','--match-set',n,direction,'-j','DROP']
def chain_rules(v): return [drop(SETS[v],'src'),drop(SETS[v],'dst')]
def related(v,c,a): return c==CHAIN or any(x in a for x in (CHAIN,SETS[v],OLD[v]))
def allowed_link(v,table,c,a):
    hs=hooks(v,table)
    # Старые прямые src-правила признаются только в прежней входящей цепочке.
    return (c in hs and a==['-j',CHAIN]) or (c==hs[0] and a in (drop(SETS[v]),drop(OLD[v])))
def ipcmd(v): return 'iptables' if v==4 else 'ip6tables'
def read_rules(v,table):
    chains=set(); rules={}
    for line in run(ipcmd(v),'-w','10','-t',table,'-S').stdout.splitlines():
        a=shlex.split(line)
        if a[:1] in (['-P'],['-N']): chains.add(a[1]); rules.setdefault(a[1],[])
        elif a[:1]==['-A']: rules.setdefault(a[1],[]).append(a[2:])
    return chains,rules

def owned(v,table,chains,rules):
    links={}; rr=rules.get(CHAIN,[])
    if any(a not in chain_rules(v) for a in rr): raise ValueError(f'Чужое правило в {CHAIN} IPv{v}/{table}')
    for c,rows in rules.items():
        if c==CHAIN: continue
        for i,a in enumerate(rows,1):
            if allowed_link(v,table,c,a): links.setdefault(c,[]).append((i,a))
            elif related(v,c,a): raise ValueError(f'Неизвестная ссылка TORGuard IPv{v}/{table}: {c} {shlex.join(a)}')
    return CHAIN in chains,rr,links

def snapshot_rules(): return {(v,t):owned(v,t,*read_rules(v,t)) for v in (4,6) for t in ('raw','filter')}
def desired(v,t,cfg):
    if t==('raw' if cfg['mode']=='iptables' else 'filter'): return True,chain_rules(v),{h:[(1,['-j',CHAIN])] for h in hooks(v,t)}
    return False,[],{}

def apply_rules(v,t,target):
    current=owned(v,t,*read_rules(v,t))
    if current==target: return
    exists,rr,links=current; want,newrr,newlinks=target
    lines=['*'+t]
    if want and not exists: lines.append(':'+CHAIN+' - [0:0]')
    for c,items in links.items():
        for _,a in items: lines.append('-D '+c+' '+shlex.join(a))
    if exists and (not want or rr!=newrr): lines.append('-F '+CHAIN)
    if want and (not exists or rr!=newrr): lines.extend('-A '+CHAIN+' '+shlex.join(a) for a in newrr)
    if exists and not want: lines.append('-X '+CHAIN)
    for c,items in newlinks.items():
        for pos,a in items: lines.append(f'-I {c} {pos} '+shlex.join(a))
    lines.append('COMMIT'); data='\n'.join(lines)+'\n'
    run(ipcmd(v)+'-restore','-w','10','--noflush','--test',data=data)
    run(ipcmd(v)+'-restore','-w','10','--noflush',data=data)
    if owned(v,t,*read_rules(v,t))!=target: raise RuntimeError(f'Правила IPv{v}/{t} не подтверждены')


def restore_rules(old):
    errs=[]
    for (v,t),state in old.items():
        try: apply_rules(v,t,state)
        except Exception as e: errs.append(str(e))
    if errs: raise RuntimeError('; '.join(errs))


def ufw_active():
    if not shutil.which('ufw'): return False
    p=run('ufw','status'); return p.stdout.startswith('Status: active')
def check_ufw(cfg):
    if cfg['mode']!='ufw': return
    if not ufw_active(): raise RuntimeError('UFW не активен; автоматически не включаю')
    for v in (4,6):
        chains,rules=read_rules(v,'filter')
        for parent,h in zip(('INPUT','OUTPUT','FORWARD'),hooks(v,'filter')):
            if h not in chains or ['-j',h] not in rules.get(parent,[]): raise RuntimeError(f'Нет активного перехода {parent} -> {h}; проверьте IPv{v} UFW')


def ensure_rules(cfg):
    check_ufw(cfg); old=snapshot_rules()
    first='raw' if cfg['mode']=='iptables' else 'filter'; second='filter' if first=='raw' else 'raw'
    try:
        for t in (first,second):
            for v in (4,6): apply_rules(v,t,desired(v,t,cfg))
    except BaseException:
        try: restore_rules(old)
        except Exception as e: log('ERROR',f'Неполный откат правил: {e}')
        raise


def edit_file(text,v,ufw=False,install_ufw=False):
    # Не удаляем COMMIT или посторонние строки между маркерами. Разрешаем только известные правила.
    out=[]; table=None; marked=False; filters=0; legacy_marker='# TOR-Blocklist' if v==4 else '# TOR-Blocklist-IPv6'
    for line in text.splitlines(keepends=True):
        s=line.strip()
        if s==MARK_BEGIN:
            if marked or table!='filter' or not ufw: raise ValueError('Некорректный маркер TORGuard')
            marked=True; continue
        if s==MARK_END:
            if not marked: raise ValueError('Непарный маркер TORGuard')
            marked=False; continue
        if s==legacy_marker and ufw:
            if marked or table not in (None,'filter','raw'): raise ValueError('Неоднозначный старый маркер TORGuard')
            continue
        if s.startswith('*'):
            if marked or table is not None: raise ValueError('Незакрытая секция файрвола')
            table=s[1:]; filters+=table=='filter'
        if s=='COMMIT':
            if marked or table is None: raise ValueError('Некорректный COMMIT')
            table=None
        own=False
        if s.startswith(':'+CHAIN+' '):
            if table not in ('raw','filter') or not re.fullmatch(':'+CHAIN+r' - \[\d+:\d+\]',s): raise ValueError('Неизвестная декларация TORGuard')
            own=True
        elif s.startswith('-A '):
            a=shlex.split(s); c=a[1]; rule=a[2:]
            if related(v,c,rule):
                if table not in ('raw','filter') or not (allowed_link(v,table,c,rule) or c==CHAIN and rule in chain_rules(v)): raise ValueError(f'Неизвестное сохранённое правило TORGuard: {s}')
                own=True
        if marked and not own and s: raise ValueError('Посторонняя строка в блоке TORGuard')
        if not own and not marked: out.append(line)
    if marked or table is not None: raise ValueError('Незакрытая секция/маркер файрвола')
    if install_ufw:
        if filters!=1: raise ValueError('Требуется одна секция filter в UFW')
        start=next(i for i,l in enumerate(out) if l.strip()=='*filter'); end=next(i for i in range(start+1,len(out)) if out[i].strip()=='COMMIT')
        hs=hooks(v,'filter')
        for h in hs:
            if not any(l.startswith(':'+h+' ') for l in out[start:end]): raise ValueError(f'Нет цепочки {h}')
        pos=next((i for i in range(start+1,end) if out[i].lstrip().startswith('-A ')),end)
        block=[':'+CHAIN+' - [0:0]\n',MARK_BEGIN+'\n']+['-A '+h+' -j '+CHAIN+'\n' for h in hs]+['-A '+CHAIN+' '+shlex.join(a)+'\n' for a in chain_rules(v)]+[MARK_END+'\n']
        out[pos:pos]=block
    return ''.join(out)


def target_from(cfg,obj=None):
    if obj is None: obj=read_bundle()
    if obj is None: out=legacy_lists(cfg)
    else:
        out,ts=bundle_targets(obj,cfg)
        if time.time()-ts>12*3600: log('WARNING','Сохранённый консенсус старше 12 часов; сохраняю предыдущую защиту')
    return out


def restore(cfg):
    # Даже при повреждении снимка создаём недостающие наборы, чтобы не сломать загрузку UFW.
    have=names()
    for k,n in SETS.items():
        if n not in have: create(n,k)
    target=target_from(cfg)
    with set_transaction(target): pass


def set_size(k):
    text=run('ipset','list','-t',SETS[k]).stdout
    m=re.search(r'^Number of entries:\s*(\d+)\s*$',text,re.M)
    if not m: raise ValueError('Не удалось получить размер '+SETS[k])
    return int(m[1])


def heal(cfg):
    target=target_from(cfg); have=names()
    # Быстрая проверка численности; периодически делаем точную сверку, не выгружая ipset каждые две минуты.
    audit=STATE/'last-audit'; now=int(time.time()); last=int(safe(audit).read_text().strip()) if audit.exists() else 0
    full=now-last>=3600 or now<last
    if any(n not in have for n in SETS.values()) or any(set_size(k)!=len(target[k]) for k in SETS) or full:
        with set_transaction(target): ensure_rules(cfg)
        atomic(audit,str(now)+'\n')
    else: ensure_rules(cfg)


def refresh(cfg):
    old=read_bundle()
    try: obj=download(cfg,old)
    except Exception:
        # Ошибка скачивания не лишает защиты; отдельно проверяем действующие правила.
        try: heal(cfg)
        except Exception as e: log('ERROR',f'Восстановление прежней защиты: {e}')
        raise
    target=bundle_targets(obj,cfg)[0]
    oldrules=snapshot_rules(); oldbytes=safe(CURRENT).read_bytes() if CURRENT.exists() else None
    with set_transaction(target):
        try:
            ensure_rules(cfg); atomic(CURRENT,canonical_json(obj)+'\n')
        except BaseException:
            try:
                if oldbytes is None: safe(CURRENT).unlink(missing_ok=True)
                else: atomic(CURRENT,oldbytes)
            except Exception as e: log('ERROR',f'Откат снимка: {e}')
            try: restore_rules(oldrules)
            except Exception as e: log('ERROR',f'Откат правил: {e}')
            raise
    log('SUCCESS',f'TORGuard: IPv4={len(target[4])}, IPv6={len(target[6])}, режим={cfg["exit"]}')


def enabled(u): return run('systemctl','is-enabled','--quiet',u,check=False).returncode==0
def active(u): return run('systemctl','is-active','--quiet',u,check=False).returncode==0

def cron_read():
    p=run('crontab','-l',check=False)
    if p.returncode and 'no crontab' not in p.stderr.lower(): raise RuntimeError('Не удалось прочитать crontab')
    return None if p.returncode else p.stdout

def cron_new(old):
    out=[]; escaped=re.escape(str(UPDATER)); lg=re.escape(str(LOG))
    known=rf'\s*0\s+\*/4\s+\*\s+\*\s+\*\s+{escaped}(?:\s+update)?(?:\s+>>\s*{lg}\s+2>&1)?\s*'
    for line in (old or '').splitlines():
        if line.lstrip().startswith('#') or str(UPDATER) not in line: out.append(line)
        elif not re.fullmatch(known,line): raise ValueError(f'Неизвестное задание TORGuard: {line}')
    out.append(f'0 */4 * * * {UPDATER} update >> {LOG} 2>&1')
    return '\n'.join(out)+'\n'


def unit_texts():
    return {UNITS[0]:f'''[Unit]
Description=Restore TORGuard sets before firewall
DefaultDependencies=no
After=local-fs.target
Before=network-pre.target ufw.service netfilter-persistent.service iptables.service ip6tables.service shutdown.target
Wants=network-pre.target
Conflicts=shutdown.target
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart={UPDATER} restore
TimeoutStartSec=240
[Install]
WantedBy=multi-user.target
''',UNITS[1]:f'''[Unit]
Description=Check TORGuard firewall rules
After={UNITS[0]} ufw.service netfilter-persistent.service iptables.service ip6tables.service
[Service]
Type=oneshot
ExecStart={UPDATER} ensure-rules
TimeoutStartSec=240
[Install]
WantedBy=multi-user.target
''',UNITS[2]:'''[Unit]
Description=Check TORGuard protection every two minutes
[Timer]
OnBootSec=2min
OnUnitActiveSec=2min
AccuracySec=15s
Unit=tor-rules.service
[Install]
WantedBy=timers.target
''',UNITS[3]:f'''[Unit]
Description=Update TORGuard on boot
After=network-online.target {UNITS[0]} {UNITS[1]}
Wants=network-online.target
[Service]
Type=oneshot
ExecStart={UPDATER} update
TimeoutStartSec=300
[Install]
WantedBy=multi-user.target
'''}


def ask_config():
    prev=None
    if safe(CONF).exists(): prev=config()
    elif safe(UPDATER).exists():
        text=UPDATER.read_text(); m=re.search(r'^MODE="(ufw|iptables)"',text,re.M); e=re.search(r'^EXIT_ONLY="([01])"',text,re.M)
        if m: prev={'mode':m[1],'exit':int(e[1]) if e else 0,'min4':100}
    default=prev['mode'] if prev else ('ufw' if ufw_active() else 'iptables')
    print('Область блокировки: входящий, исходящий и транзитный IPv4/IPv6\n\n  1. UFW\n  2. iptables (RAW)\n')
    choice=input(f'Выберите файрвол [1–2, Enter = {1 if default=="ufw" else 2}]: ').strip() or ('1' if default=='ufw' else '2')
    if choice not in ('1','2'): raise ValueError('Неверный режим')
    d='2' if prev and prev['exit'] else '1'
    nodes=input(f'1) Все работающие публичные реле; 2) Реле с флагом Exit + Bulk Exit List [Enter = {d}]: ').strip() or d
    if nodes not in ('1','2'): raise ValueError('Неверный тип узлов')
    cfg={'mode':'ufw' if choice=='1' else 'iptables','exit':int(nodes=='2'),'min4':prev['min4'] if prev else 100}
    log('INFO','Перед применением правил убедитесь в доступности консоли VPS.')
    boot=enabled(UNITS[3]) if (UNIT/UNITS[3]).exists() else input('Скачивать список при загрузке VPS? [y/N]: ').lower()=='y'
    return cfg,boot


def install_self(source):
    cfg,boot=ask_config(); check_ufw(cfg); safe(LOG)
    ensure_dir(CONF_DIR/'backup'); backup=Path(tempfile.mkdtemp(prefix='install.',dir=CONF_DIR/'backup'))
    ufw_paths={v:Path('/etc/ufw/before.rules' if v==4 else '/etc/ufw/before6.rules') for v in (4,6)}
    persist={v:Path(f'/etc/iptables/rules.v{v}') for v in (4,6)}
    paths=[UPDATER,CONF,CURRENT,ROTATE]+([LOG] if not LOG.exists() else [])+[UNIT/u for u in UNITS]+list(ufw_paths.values())+list(persist.values())
    snapshots={}; modified=[]
    for p in paths:
        safe(p)
        if p.exists():
            snapshots[p]=(p.read_bytes(),stat.S_IMODE(p.stat().st_mode)); shutil.copy2(p,backup/str(p).replace('/','_'))
        else: snapshots[p]=None
    oldenabled={u:enabled(u) for u in UNITS}; oldactive={u:active(u) for u in UNITS}
    oldcron=cron_read() if shutil.which('crontab') else None
    atomic(backup/'crontab',oldcron or '')
    for v in (4,6):
        cmd=ipcmd(v)+'-save'
        if shutil.which(cmd): atomic(backup/(cmd+'.txt'),run(cmd).stdout)
    if shutil.which('ipset'): atomic(backup/'ipset.save',run('ipset','save').stdout)
    log('INFO',f'Резервные копии: {backup}')
    missing=[p for p,cmd in [('ipset','ipset'),('iptables','iptables'),('curl','curl'),('logrotate','logrotate'),('cron','crontab')] if not shutil.which(cmd)]
    if missing:
        run('apt-get','update','-qq',timeout=600); run('apt-get','install','-y','--no-install-recommends',*missing,timeout=600)
    for cmd in ('ipset','iptables','ip6tables','iptables-restore','ip6tables-restore','curl','systemctl','systemd-analyze','crontab','logrotate'):
        if not shutil.which(cmd): raise RuntimeError(f'Нет команды {cmd}')
    if 'cron' in missing: run('systemctl','enable','--now','cron.service')
    if not active('cron.service') or not enabled('cron.service'): raise RuntimeError('Cron должен быть активен и включён')
    crontext=cron_new(oldcron); oldrules=snapshot_rules(); changes={}
    for v in (4,6):
        p=ufw_paths[v]
        if p.exists(): changes[p]=(v,edit_file(p.read_text(),v,True,cfg['mode']=='ufw'),True)
        elif cfg['mode']=='ufw': raise RuntimeError(f'Нет {p}')
        p=persist[v]
        if p.exists(): changes[p]=(v,edit_file(p.read_text(),v),False)
    old=read_bundle()
    try: obj=download(cfg,old)
    except Exception as e:
        if not old or old['exit']!=cfg['exit']: raise
        bundle_targets(old,cfg); obj=old; log('WARNING',f'Загрузка не удалась, используется снимок того же режима: {e}')
    target=bundle_targets(obj,cfg)[0]
    cron_changed=False; unit_changes=False; rules_changed=False
    def write(p,data,mode=None):
        if p not in modified: modified.append(p)
        atomic(p,data,mode)
    with set_transaction(target):
        try:
            for p,(v,data,ufw) in changes.items():
                if p.read_text()!=data:
                    args=[ipcmd(v)+'-restore','-w','10','--test']+(['--noflush'] if ufw else [])
                    run(*args,data=data)
            rules_changed=True; ensure_rules(cfg)
            for p,(v,data,ufw) in changes.items():
                if data!=p.read_text(): write(p,data)
            write(CONF,f'# Конфигурация TORGuard. Не исполняется как shell.\nMODE={cfg["mode"]}\nEXIT_ONLY={cfg["exit"]}\nMIN_ENTRIES={cfg["min4"]}\n',0o600)
            write(CURRENT,canonical_json(obj)+'\n',0o600); write(UPDATER,source,0o700)
            if not LOG.exists(): write(LOG,'',0o600)
            write(ROTATE,f'{LOG} {{\n    daily\n    rotate 7\n    missingok\n    notifempty\n    compress\n    delaycompress\n    create 0600 root root\n}}\n',0o644)
            # Не запускаем oneshot под общей блокировкой. Таймер может поставить задачу в очередь.
            texts=unit_texts()
            with tempfile.TemporaryDirectory(prefix='torguard-units-') as d:
                for u,data in texts.items(): (Path(d)/u).write_text(data)
                run('systemd-analyze','verify',*[Path(d)/u for u in UNITS])
            unit_changes=True
            for u,data in texts.items():
                if u!=UNITS[3] or boot or (UNIT/u).exists(): write(UNIT/u,data,0o644)
            run('systemctl','daemon-reload')
            for u in UNITS[:3]+([UNITS[3]] if boot else []): run('systemctl','enable',u)
            if cron_read()!=oldcron: raise RuntimeError('Crontab изменился параллельно')
            cron_changed=True; run('crontab','-',data=crontext)
            if cron_read()!=crontext: raise RuntimeError('Cron не подтверждён')
            if not all(enabled(u) for u in UNITS[:3]+([UNITS[3]] if boot else [])): raise RuntimeError('Автозапуск не подтверждён')
            ensure_rules(cfg)
            if live_sets()!=target: raise RuntimeError('Итоговая проверка наборов не пройдена')
            run('systemctl','start',UNITS[2])
            if not active(UNITS[2]): raise RuntimeError('Таймер не активен')
        except BaseException:
            log('ERROR','Установка не завершена; откатываю изменения')
            failures=[]
            def attempt(fn):
                try: fn()
                except Exception as e: failures.append(str(e))
            if unit_changes:
                if not oldactive[UNITS[2]]: attempt(lambda:run('systemctl','stop',UNITS[2]))
                for u in UNITS:
                    if not oldenabled[u] and (UNIT/u).exists(): attempt(lambda u=u:run('systemctl','disable',u))
            if cron_changed: attempt(lambda:run('crontab','-r') if oldcron is None else run('crontab','-',data=oldcron))
            if rules_changed: attempt(lambda:restore_rules(oldrules))
            for p in reversed(modified):
                def undo(p=p):
                    if snapshots[p] is None: safe(p).unlink(missing_ok=True)
                    else: atomic(p,*snapshots[p])
                attempt(undo)
            if unit_changes:
                attempt(lambda:run('systemctl','daemon-reload'))
                for u in UNITS:
                    if oldenabled[u]: attempt(lambda u=u:run('systemctl','enable',u))
                if oldactive[UNITS[2]]: attempt(lambda:run('systemctl','start',UNITS[2]))
            if failures: log('ERROR','Неполный откат: '+'; '.join(failures))
            log('INFO',f'Резервные копии сохранены: {backup}; пакеты APT не удаляются')
            raise
    log('SUCCESS',f'TORGuard настроен: IPv4={len(target[4])}, IPv6={len(target[6])}, режим={cfg["mode"]}')
    purge_tree(backup)
    log('INFO','Обновление каждые 4 часа; временная копия успешной установки удалена')


def purge_tree(path, remove=True):
    if path.is_symlink(): raise RuntimeError(f'Небезопасный каталог {path}')
    if not path.exists(): return
    if not path.is_dir() or path.stat().st_uid!=0 or path.stat().st_mode & 0o022:
        raise RuntimeError(f'Небезопасный каталог {path}')
    # mountinfo обнаруживает также bind-mount на том же устройстве.
    mounts={Path(re.sub(r'\\([0-7]{3})',lambda m:chr(int(m[1],8)),row.split()[4])) for row in Path('/proc/self/mountinfo').read_text().splitlines()}
    for item in mounts:
        if item==path or path in item.parents: raise RuntimeError(f'Точка монтирования {item}')
    if remove: shutil.rmtree(path)


def purge_artifacts():
    logfile=LOG
    for p in [logfile,*logfile.parent.glob(logfile.name+'.*')]:
        if p==logfile or re.fullmatch(re.escape(logfile.name)+r'\.[0-9]+(?:\.gz)?',p.name):
            if safe(p).exists(): p.unlink()
    for path in (STATE,CONF_DIR,):
        purge_tree(path)


def uninstall_self():
    # Только современная установка: не угадываем принадлежность старых файлов.
    if safe(CONF).exists(): config()
    if safe(UPDATER).exists() and 'TORGUARD_PY_EOF' not in UPDATER.read_text():
        raise RuntimeError('Не подтверждён установленный обновлятор; сначала обновите установку')
    for path in (STATE,CONF_DIR): purge_tree(path,remove=False)
    unit_files=[]; expected=unit_texts()
    for u in UNITS:
        p=safe(UNIT/u)
        fragment=run('systemctl','show','-p','FragmentPath','--value',u).stdout.strip()
        dropins=run('systemctl','show','-p','DropInPaths','--value',u).stdout.strip()
        if dropins or (fragment and fragment!=str(p)):
            raise RuntimeError(f'Чужая конфигурация службы {u}')
        if p.exists():
            if p.read_text()!=expected[u]: raise RuntimeError(f'Изменённый файл службы {u}')
            unit_files.append(p)
    local_files=[UPDATER,CONF,CURRENT,LEGACY,ROTATE,STATE/'last-attempt.0',STATE/'last-attempt.1']+unit_files
    changes={}
    for v in (4,6):
        for p,is_ufw in ((Path('/etc/ufw/before.rules' if v==4 else '/etc/ufw/before6.rules'),True),(Path(f'/etc/iptables/rules.v{v}'),False)):
            if safe(p).exists():
                text=p.read_text()
                edited=edit_file(text,v,ufw=True) if is_ufw else edit_file(text,v)
                if edited!=text:
                    run('iptables-restore' if v==4 else 'ip6tables-restore','-w','10','--test',*(('--noflush',) if is_ufw else ()),data=edited)
                    changes[p]=edited
    # В сторонних сохранённых файлах ссылки должны быть разобраны вручную.
    for p in (Path('/etc/iptables/ipsets'),Path('/etc/ufw/user.rules'),Path('/etc/ufw/user6.rules'),Path('/etc/ufw/after.rules'),Path('/etc/ufw/after6.rules')):
        if safe(p).exists():
            for line in p.read_text().splitlines():
                if not line.lstrip().startswith('#') and any(re.search(r'(?<![\w-])'+re.escape(x)+r'(?![\w-])',line) for x in (*SETS.values(),'TORGUARD-BLOCK')):
                    raise RuntimeError(f'Сторонняя сохранённая ссылка: {p}')
    oldcron=cron_read()
    cron_lines=cron_new(oldcron).splitlines()[:-1]
    newcron='\n'.join(cron_lines)+ ('\n' if cron_lines else '')
    oldrules=snapshot_rules()
    empty={(v,t):(False,[],{}) for v in (4,6) for t in ('raw','filter')}
    live_sets()  # Проверка типов и содержимого собственных наборов.
    existing=names()
    saved_sets={n:run('ipset','save',n).stdout for n in SETS.values() if n in existing}
    snapshots={}
    for p in set(local_files)|set(changes):
        if safe(p).exists(): snapshots[p]=(p.read_bytes(),stat.S_IMODE(p.stat().st_mode))
    oldenabled={p.name:enabled(p.name) for p in unit_files}
    oldactive={p.name:active(p.name) for p in unit_files}
    print('Удаляются собственные правила, наборы, службы, cron и конфигурация. Общий firewall сохраняется. Собственные журналы, состояние и все резервные копии будут удалены.')
    if input('Подтвердите удаление [y/N]: ').strip().lower()!='y':
        log('INFO','Удаление отменено'); return
    ensure_dir(CONF_DIR/'backup')
    backup=Path(tempfile.mkdtemp(prefix='uninstall.',dir=CONF_DIR/'backup'))
    for p,(data,mode) in snapshots.items(): atomic(backup/str(p).replace('/','_'),data,0o600)
    atomic(backup/'crontab',oldcron or '')
    atomic(backup/'ipset.save',''.join(saved_sets.values()))
    for v in (4,6): atomic(backup/f'iptables-v{v}.save',run('iptables-save' if v==4 else 'ip6tables-save').stdout)
    changed=[]; removed_sets=[]; cron_changed=False; touched_units=False; rules_changed=False
    try:
        if cron_read()!=oldcron: raise RuntimeError('Crontab изменился параллельно')
        for p,(data,mode) in snapshots.items():
            if safe(p).read_bytes()!=data: raise RuntimeError(f'Файл изменился параллельно: {p}')
        touched_units=True
        for p in sorted(unit_files,key=lambda p:not p.name.endswith('.timer')):
            run('systemctl','stop',p.name)
            run('systemctl','disable',p.name)
        if cron_read()!=oldcron: raise RuntimeError('Crontab изменился параллельно')
        if newcron!=(oldcron or ''):
            cron_changed=True; run('crontab','-',data=newcron)
            if (cron_read() or '')!=newcron: raise RuntimeError('Расписание не подтверждено')
        for p,text in changes.items():
            if safe(p).read_bytes()!=snapshots[p][0]: raise RuntimeError(f'Файл изменился параллельно: {p}')
            changed.append(p); atomic(p,text,snapshots[p][1])
        rules_changed=True; restore_rules(empty)
        if snapshot_rules()!=empty: raise RuntimeError('Удаление правил не подтверждено')
        for name in saved_sets:
            result=run('ipset','list','-t',name).stdout
            if not re.search(r'^References:\s*0\s*$',result,re.M): raise RuntimeError(f'Сторонняя ссылка на ipset {name}')
        for name in saved_sets:
            run('ipset','destroy',name); removed_sets.append(name)
        for p in local_files:
            if p in snapshots:
                if safe(p).read_bytes()!=snapshots[p][0]: raise RuntimeError(f'Файл изменился параллельно: {p}')
                changed.append(p); p.unlink()
        run('systemctl','daemon-reload')
        if any(active(u) or enabled(u) for u in UNITS): raise RuntimeError('Остались активные службы')
        if set(SETS.values()) & names(): raise RuntimeError('Остались наборы ipset')
    except BaseException:
        errors=[]
        def attempt(f):
            try: f()
            except Exception as e: errors.append(str(e))
        for name in removed_sets: attempt(lambda name=name:run('ipset','restore',data=saved_sets[name]))
        for p in reversed(changed):
            attempt(lambda p=p:atomic(p,*snapshots[p]))
        if rules_changed: attempt(lambda:restore_rules(oldrules))
        if cron_changed:
            if (cron_read() or '')==newcron: attempt(lambda:run('crontab','-',data=oldcron or ''))
            else: errors.append('Crontab изменён параллельно; копия сохранена')
        if touched_units:
            attempt(lambda:run('systemctl','daemon-reload'))
            for u in oldenabled:
                if oldenabled[u]: attempt(lambda u=u:run('systemctl','enable',u))
                if oldactive[u]: attempt(lambda u=u:run('systemctl','start','--no-block',u))
        if errors: log('ERROR','Неполный откат: '+'; '.join(errors))
        log('INFO',f'Резервная копия: {backup}')
        raise
    purge_artifacts()
    log('SUCCESS','TORGuardInstaller удалён вместе с собственными данными и копиями')


def main():
    if os.geteuid()!=0: raise RuntimeError('Запустите от имени root')
    os.umask(0o077)
    cmd=sys.argv[1] if len(sys.argv)>1 else 'update'
    if cmd not in ('install','--uninstall','restore','update','ensure-rules') or len(sys.argv)>2: raise ValueError('Использование: update-tor-list.sh [update|restore|ensure-rules]')
    with lock(120):
        if cmd=='--uninstall':
            if __file__=='<stdin>': raise RuntimeError('Для удаления запустите установщик с --uninstall')
            uninstall_self(); return
        ensure_dir(CONF_DIR); ensure_dir(STATE)
        if cmd=='install':
            if __file__=='<stdin>': raise RuntimeError('Используйте установщик')
            if not Path('/run/systemd/system').is_dir(): raise RuntimeError('Требуется работающий systemd')
            source="#!/bin/bash\nexec /usr/bin/python3 - \"$@\" <<'TORGUARD_PY_EOF'\n"+Path(__file__).read_text()+"\nTORGUARD_PY_EOF\n"
            install_self(source); return
        cfg=config()
        if cmd=='restore': restore(cfg)
        elif cmd=='ensure-rules': heal(cfg)
        else: refresh(cfg)


if __name__=='__main__':
    def interrupted(signum,frame): raise KeyboardInterrupt(f'Сигнал {signum}')
    signal.signal(signal.SIGTERM,interrupted)
    try: main()
    except (Exception,KeyboardInterrupt) as e:
        log('ERROR',str(e) or type(e).__name__); sys.exit(1)
TORGUARD_INSTALL_PY
# Экран установки (не используется плановым обновлятором).
if [[ -t 1 && ${TERM:-dumb} != dumb && -z ${NO_COLOR+x} ]]; then
    printf '\033[1;36m%s\n%s\033[0m\n%s\n\033[1;36m%s\033[0m\n\n' '━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━' 'TORGuardInstaller' 'Фильтрация публичных узлов Tor' '━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━'
else
    printf '%s\n' '━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━' 'TORGuardInstaller' 'Фильтрация публичных узлов Tor' '━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━' ''
fi
/usr/bin/python3 "$work/core.py" "${1:-install}"
