# TORGuardInstaller

## Описание

Двусторонняя блокировка IPv4/IPv6-трафика с адресов и на адреса публичных узлов Tor через ipset, включая транзитный трафик. Списки формируются по Onionoo и Tor Bulk Exit List, обновляются каждые 4 часа; правила защиты проверяются каждые 2 минуты.

Поддерживаемые системы: Debian/Ubuntu; root, systemd, Python 3, cron.

## Установка

```bash
sudo bash -c 's=$(curl -fsSL https://raw.githubusercontent.com/sngvy/TORGuardInstaller/main/TORGuardInstaller.sh) && [[ -n $s ]] && bash <(printf "%s\n" "$s")'
```

## Настройка

- **Файрвол:** UFW или iptables (RAW).
- **Узлы Tor:** все работающие публичные реле либо Exit-реле и Bulk Exit List.
- **Обновление при загрузке:** включить или отключить при первой установке.

## Удаление

```bash
sudo bash -c 's=$(curl -fsSL https://raw.githubusercontent.com/sngvy/TORGuardInstaller/main/TORGuardInstaller.sh) && [[ -n $s ]] && bash <(printf "%s\n" "$s") --uninstall'
```

## Файлы и службы

| Путь | Назначение |
|---|---|
| `/etc/torguard/` | Конфигурация |
| `/etc/torguard/backup/` | Временные резервные копии для отката при ошибках |
| `/var/lib/torguard/` | Состояние и списки |
| `/usr/local/bin/update-tor-list.sh` | Обновление списков и управление правилами |
| `/var/log/tor_block_update.log` | Журнал обновлений |
| `/etc/logrotate.d/tor-guard` | Ротация журнала |

| Служба | Назначение |
|---|---|
| `tor-ipset.service` | Восстановление ipset при загрузке |
| `tor-rules.service` | Проверка и восстановление правил |
| `tor-rules.timer` | Проверка каждые 2 минуты |
| `tor-update.service` | Обновление при загрузке (опционально) |
| `cron` | Обновление списка каждые 4 часа |

## Диагностика

```bash
# Состояние таймера
systemctl status tor-rules.timer

# Список ipset
sudo ipset list -n

# Расписание обновлений
sudo crontab -l

# Журнал обновлений
sudo tail -n 50 /var/log/tor_block_update.log
```

Ручное обслуживание:

```bash
# Обновление списка
sudo /usr/local/bin/update-tor-list.sh update

# Проверка и восстановление правил
sudo /usr/local/bin/update-tor-list.sh ensure-rules
```
