# paranoia.matrix

Админ-панель для Matrix-сервера на Synapse: пользователи, комнаты и пространства, серверные
уведомления, журнал действий администраторов. PHP 8.1+ с расширениями `curl` и `mbstring`,
без базы данных, фреймворков и внешних зависимостей.

## Структура

```
public/          единственный каталог, который отдаёт веб-сервер
  index.php      точка входа
  assets/        app.css, app.js, favicon.svg
src/             конфиг, сессии, CSRF, троттлинг, клиент Synapse, обработчики действий
views/           шаблоны страниц
deploy/          SERVER-HARDENING.md — закрытие находок аудита на сервере
config.ini       настройки (не в git, вне web root)
```

## Установка

1. Склонируйте репозиторий, например в `/var/www/paranoia.matrix`.
2. `cp config.ini.example config.ini` и заполните. Панель лучше ставить на тот же сервер,
   что и Synapse, и указывать `server = "http://127.0.0.1:8008"`.
3. Создайте каталоги и отдайте их пользователю PHP-FPM:

   ```bash
   sudo install -d -o www-data -g www-data -m 750 /var/log/paranoia-matrix /var/lib/paranoia-matrix
   sudo chown root:www-data config.ini && sudo chmod 640 config.ini
   ```
4. Настройте веб-сервер так, чтобы наружу отдавались только `public/index.php` и `public/assets/`.
   Конфигурация nginx и PHP-FPM живёт в инфраструктурном репозитории (Ansible-роль `matrix_admin`).
5. Ограничьте доступ по адресам: `allow`/`deny` в nginx и `allowed_ips` в `config.ini`.

### Обновление со старой версии

Раньше PHP-файлы лежали в корне репозитория. Теперь точка входа — `public/index.php`, стили и
скрипты — в `public/assets/`; роль деплоя нужно обновить под эту структуру. Старый `config.ini`
подходит без изменений — новые параметры имеют значения по умолчанию. Панель отказывается работать
по HTTP: PHP должен получать `HTTPS=on` (стандартный `fastcgi_params` nginx передаёт его сам).

## Что сделано для безопасности

- **Web root — только `public/`.** `config.ini`, код и `.git` веб-сервером не отдаются.
- **Сессии:** cookie `__Host-`, `Secure`, `HttpOnly`, `SameSite=Strict`; новый идентификатор при входе;
  выход через 15 минут простоя и через 8 часов в любом случае; привязка к браузеру. При выходе
  access-токен отзывается на Synapse, а не просто забывается.
- **Вход:** счётчик неудачных попыток хранится на диске по адресу клиента и по имени пользователя —
  сброс cookie его не обнуляет. Одинаковое сообщение для неверного пароля и для не-администратора.
  Все попытки пишутся в журнал.
- **CSRF:** токен на каждой форме плюс проверка `Origin` и `Sec-Fetch-Site`. Выход — POST, не ссылка.
- **Заголовки:** строгий CSP (`default-src 'none'`, скрипты и стили только свои, без inline),
  HSTS, `frame-ancestors 'none'`, `no-referrer`, `no-store`. Ни одного внешнего ресурса.
- **Ввод:** идентификаторы пользователей и комнат, роли и размеры страниц проверяются по белым
  спискам до обращения к Synapse. Создание пользователя не перезаписывает существующую учётную запись.
- **Журнал:** управляющие символы вырезаются (нельзя подделать строку), пишется адрес клиента,
  неудачные действия тоже фиксируются. CSV-экспорт защищён от формул в ячейках.
- **Транспорт к Synapse:** только HTTPS либо HTTP на loopback; редиректы не выполняются.
- **Пароли:** минимум 12 символов (настраивается), встроенный генератор.

## Локальный запуск для разработки

```bash
cp config.ini.example config.ini      # allow_insecure_http = true, state_dir и log_file — в /tmp
php -S 127.0.0.1:8080 -t public
```


## Departments, last connection and table controls

Departments are panel-only metadata. Assign an existing department, enter a new
one, or clear it in **Users → Manage → Department**. New users can be assigned at
creation. Filter by department or enable **Group by department**. Roles and chat
permissions are unchanged. One account has one department. Names are limited to
80 characters; stored values are escaped on output.

The mapping is stored in the private `security.state_dir` as
`departments-<homeserver hash>.json`, scoped by `matrix.domain`. Back up this file
with the panel state. Writes use an exclusive lock and atomic replacement. Keep
this directory outside the webroot and writable by PHP; code updates preserve it.
No Synapse database migration is needed.

**Last connection (UTC)** uses Synapse's `last_seen_ts`. It includes background
client synchronization and can lag the current time. A dash means no timestamp
was reported; it is not evidence that an account has never been used.

Click a column heading to sort, and click again to reverse direction. Sorting
and filters are preserved in pagination and after user actions. Server-supported
sorts run in Synapse before pagination. Department/role/grouping and room-kind
sorting load the complete searched set first (up to 25,000 rows); larger sets
show an error and require a narrower search, rather than sorting a partial page.
Department grouping is primary; the selected column sorts within each department.

All single-value selects have themed menus with keyboard navigation, selected
indicators and search for longer lists. Escape closes the menu, Tab proceeds to
the next control. Native selects remain available with JavaScript disabled.
Deploy `src/departments.php` with the other application files.
