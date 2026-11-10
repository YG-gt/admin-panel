# Закрытие находок аудита на сервере

Эти шаги выполняются на сервере с Synapse — в репозитории админки их исправить нельзя.
Порядок соответствует приоритетам из таблицы аудита. Команды рассчитаны на Debian/Ubuntu;
замените `trustsend.pro` и `SERVER_IP` на свои значения.

Перед началом: снимите бэкап (`pg_dump` базы Synapse, каталог `media_store`,
`homeserver.yaml`, файл `*.signing.key`) и держите открытой вторую SSH-сессию.

## 1. Порт 8008: Synapse напрямую, без TLS, мимо nginx — критично

Найдите, кто слушает порт и на каком адресе:

```bash
sudo ss -tlnp | grep -E ':(8008|8448)\b'
```

Если видно `0.0.0.0:8008` или `*:8008`, порт открыт всему интернету.

**Synapse установлен пакетом или через pip.** В `homeserver.yaml` привяжите listener к loopback:

```yaml
listeners:
  - port: 8008
    type: http
    tls: false
    x_forwarded: true
    bind_addresses: ['127.0.0.1', '::1']
    resources:
      - names: [client, federation]
        compress: false
```

```bash
sudo systemctl restart matrix-synapse
```

**Synapse в Docker.** Docker публикует порты в обход ufw, поэтому правило файрвола не поможет —
менять нужно сам маппинг порта:

```yaml
# docker-compose.yml
ports:
  - "127.0.0.1:8008:8008"     # было "8008:8008"
```

```bash
docker compose up -d
```

Дополнительно закройте порт файрволом (вторая линия защиты):

```bash
sudo ufw deny 8008/tcp
sudo ufw status verbose
```

Проверка **с другой машины** (не с сервера):

```bash
curl -m 5 http://SERVER_IP:8008/_matrix/client/versions    # ожидается таймаут или connection refused
curl -s https://trustsend.pro/_matrix/client/versions      # ожидается JSON — клиенты работают через nginx
```

### После закрытия: считайте учётные данные скомпрометированными

Пока порт был открыт без TLS, пароли и access-токены, которые ходили через него, могли быть
перехвачены. Поэтому:

1. Смените пароли всех администраторов (в панели: Users → Manage → Change password —
   это заодно разлогинит все их устройства).
2. Если в `homeserver.yaml` задан `registration_shared_secret` — сгенерируйте новый
   (`openssl rand -hex 32`) и перезапустите Synapse.
3. Просмотрите список администраторов и недавно созданных пользователей — нет ли чужих.
4. Проверьте логи Synapse на обращения к `/_synapse/admin` с внешних адресов:
   `sudo grep '_synapse/admin' /var/log/matrix-synapse/homeserver.log | grep -v 127.0.0.1 | tail -50`

## 2. Admin API доступен публично (в том числе на 443)

Admin API не должен быть доступен из интернета вообще. В nginx наружу проксируются только
`/_matrix` и `/_synapse/client`, а admin API отдаёт 404:

```nginx
location ^~ /_synapse/admin { return 404; }
location ~ ^(/_matrix|/_synapse/client) {
    proxy_pass http://127.0.0.1:8008;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $remote_addr;
    proxy_set_header X-Forwarded-Proto $scheme;
}
```

Образец полной конфигурации — шаблон `nginx.conf.j2` роли `matrix` в инфраструктурном репозитории.

Админка после этого должна ходить в Synapse по loopback. В `config.ini` панели:

```ini
[matrix]
server = "http://127.0.0.1:8008"
```

Если панель стоит на другом сервере, чем Synapse, вместо `return 404` разрешите в nginx только её адрес:

```nginx
location ^~ /_synapse/admin {
    allow 203.0.113.10;      # адрес сервера с панелью
    deny  all;
    proxy_pass http://127.0.0.1:8008;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $remote_addr;
    proxy_set_header X-Forwarded-Proto $scheme;
}
```

Проверка снаружи:

```bash
curl -s -o /dev/null -w '%{http_code}\n' https://trustsend.pro/_synapse/admin/v1/server_version   # ожидается 404 или 403
```

## 3. Synapse 1.138.0 устарел

На 10 ноября 2026 последний стабильный релиз — **1.164.0** (27 октября). Между 1.138 и ним вышел
security-релиз 1.157.2 (28 июля 2026) с исправлениями уровня High: раскрытие событий чужих комнат
через федерацию, подделка to-device сообщений, исчерпание памяти запросами `multipart/form-data`.
Актуальную версию смотрите на https://github.com/element-hq/synapse/releases

Перед обновлением прочитайте заметки для **каждой** версии между 1.138 и целевой:
https://element-hq.github.io/synapse/latest/upgrade.html — там перечислены изменения,
требующие действий (минимальные версии Python/PostgreSQL, удалённые опции). В частности,
в 1.157.0 удалена экспериментальная делегация авторизации MSC3861 — если она у вас включена,
сначала переведите конфиг на стабильную интеграцию с Matrix Authentication Service.

```bash
# пакет Debian/Ubuntu (репозиторий packages.matrix.org)
sudo apt update && sudo apt install --only-upgrade matrix-synapse-py3

# Docker
docker compose pull synapse && docker compose up -d synapse

# pip в virtualenv
/path/to/venv/bin/pip install --upgrade matrix-synapse && sudo systemctl restart matrix-synapse
```

Проверка (с самого сервера — снаружи admin API уже закрыт):

```bash
curl -s http://127.0.0.1:8008/_synapse/admin/v1/server_version
sudo journalctl -u matrix-synapse -n 50 --no-pager
```

Чтобы не отставать снова: включите `unattended-upgrades` для репозитория matrix.org либо
подпишитесь на релизы репозитория element-hq/synapse (Watch → Custom → Releases, Security alerts).

## 4. Федерация с 752 серверами

Если сервер корпоративный и общение с чужими серверами не нужно — ограничьте федерацию списком:

```yaml
# homeserver.yaml
federation_domain_whitelist:
  - trustsend.pro
  # - partner.example
```

Пустой список (`federation_domain_whitelist: []`) отключает федерацию полностью; тогда порт 8448
можно закрыть. Учтите: комнаты, уже связанные с чужими серверами, перестанут с ними синхронизироваться.

## 5. Порт 53 (DNS)

```bash
sudo ss -ulnp | grep ':53\b'; sudo ss -tlnp | grep ':53\b'
dig +short @SERVER_IP example.com      # с другой машины
```

Если `dig` снаружи возвращает ответ — это открытый резолвер, его используют для DDoS-усиления.
Привяжите DNS-сервис к `127.0.0.1` (или отключите его) и закройте порт: `sudo ufw deny 53`.
`systemd-resolved` на `127.0.0.53` снаружи недоступен и проблемой не является.

## 6. E2EE нигде не форсится

```yaml
# homeserver.yaml — шифрование по умолчанию для всех новых комнат (или "invite" — только для приватных)
encryption_enabled_by_default_for_room_type: all
```

Настройка действует только на новые комнаты. Существующие: в панели на странице Rooms у каждой
комнаты теперь виден статус шифрования; включить его в старой комнате может её администратор в клиенте
(отключить обратно нельзя). Комнаты, созданные из панели, по умолчанию создаются зашифрованными.

## 7. Порт 7881

7881/tcp — порт по умолчанию для RTC-over-TCP у LiveKit (звонки Element Call). Проверьте:

```bash
sudo ss -tlnp | grep ':7881\b'
```

Если это `livekit-server` и звонки используются — порт должен оставаться открытым. Если процесс
незнакомый или звонки не нужны — остановите сервис и закройте порт.

## Итоговая проверка снаружи

```bash
nmap -Pn -p 53,80,443,7881,8008,8448 SERVER_IP
```

Ожидается: открыты 80 и 443 (8448 — если федерация не делегирована на 443; 7881 — только при
работающих звонках), 8008 и 53 — closed/filtered.
