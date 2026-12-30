# Обновление и откат установленного IronCell OS

IronCell OS использует транзакционные OCI-развёртывания bootc. Проверка
обновления и подготовка следующего развёртывания не означают перезагрузку
узла. Откат переключает ОС на предыдущий bootc deployment, включая его
настройки /etc; содержимое /var, в том числе /var/lib/ironcell, при этом
**не откатывается**. Перед обновлением сделайте независимую резервную
копию, подготовьте консоль восстановления и запланируйте простой.

## Граница доверия

Поддерживаемые каналы: ghcr.io/dantiox/ironcell:home-beta и
ghcr.io/dantiox/ironcell:latest. Управляемый путь сохраняет настроенный
канал и не принимает произвольный registry, тег, путь, команду или
параметры bootc. В установленном состоянии bootc status --json должен
подтверждать registry transport и signature: containerPolicy.

Образ содержит публичный ключ и правило sigstoreSigned для репозитория
IronCell, сохраняя запрет по умолчанию у secureblue. **Не заменяйте ключ,
не редактируйте policy.json и не отключайте подписи при ошибке проверки.**
Наличие OCI-тега или контрольной суммы ISO не доказывает наличие подписи.
До публикации действительно подписанного образа сетевое обновление
может быть недоступно. Эта реализация не подписывает и не публикует образы.

Штатный современный secureblue bootc-upgrade.service вызывает проверку
provenance secureblue, которая предназначена для репозитория
ghcr.io/secureblue/* и его собственной SLSA-аттестации. Она не доказывает
происхождение производного образа ghcr.io/dantiox/ironcell. Поэтому
выделенный путь IronCell принимает только указанные выше каналы и
собственную политику проверки подписи репозитория; он не разрешает
произвольные ссылки и не утверждает, что проверена SLSA-аттестация
IronCell. Полная независимая проверка подписанного release provenance
IronCell остаётся отдельным обязательным приёмочным этапом.

Некоторые старые установки из ISO могут иметь неподписанный режим origin.
Управляемые операции на таком узле должны отказать. Если уже получен
подписанный образ из доверенного канала, администратор может отдельно
рассмотреть локальную миграцию через штатный bootc, явно требуя политику
подписей, например для **текущего** канала домашней беты:

~~~sh
run0 bootc status
run0 bootc switch --enforce-container-sigpolicy ghcr.io/dantiox/ironcell:home-beta
run0 bootc status --json
~~~

Команда switch подготавливает новое развёртывание без флага --apply;
она не является автоматической частью API. Не выполняйте её, если текущий
канал отличается или подпись не проверяется. Проверьте подготовленный
digest по независимому доверенному источнику до отдельной перезагрузки.
Для полноценного теста отката нужны два известных развёртывания одного
подписанного канала, а не неподписанный прежний origin.

## Установленная служба и исключение параллельных обновлений

Новое изображение устанавливает socket activation
ironcell-host-updater.socket и ironcell-host-updater@.service.
Сокет /run/ironcell-host-updater.sock принадлежит root, режим 0600.
Отдельный фиксированный helper работает от root, хранит состояние в
/var/lib/ironcell-host-updater (0700) и допускает только заранее
определённые операции. Существующий sandbox службы ironcelld не ослабляется.
Ни один вызов helper не выполняет reboot.

В новых образах маскируются только конкурирующие автоматические обновления ОС:
- bootc-fetch-apply-updates.timer и .service;
- bootc-upgrade.timer и .service (новые версии bootc);
- rpm-ostreed-automatic.timer и .service;
- upgrade-on-boot.service (в некоторых вариантах secureblue).

Это предотвращает незапланированное переключение ОС и перезапись подготовленного
отката. Не отключаются обновления гостевых контейнеров, Flatpak или firmware.
На старой установке, где обнаружен другой активный/включённый OS updater
(например uupd.timer), сначала организуйте единственный управляемый
путь обновлений. Не управляйте одной OSTree/bootc установкой параллельно
из API, системного терминала, автоматического таймера или другого сервиса.

После установки нового образа проверьте состояние:

~~~sh
systemctl is-enabled ironcell-host-updater.socket
systemctl is-active ironcell-host-updater.socket
systemctl is-enabled bootc-fetch-apply-updates.timer bootc-fetch-apply-updates.service
systemctl is-enabled bootc-upgrade.timer bootc-upgrade.service
systemctl is-enabled rpm-ostreed-automatic.timer rpm-ostreed-automatic.service upgrade-on-boot.service
systemctl is-active bootc-fetch-apply-updates.timer bootc-fetch-apply-updates.service
systemctl is-active bootc-upgrade.timer bootc-upgrade.service
systemctl is-active rpm-ostreed-automatic.timer rpm-ostreed-automatic.service upgrade-on-boot.service
run0 stat -c '%U %a %F' /run/ironcell-host-updater.sock
~~~

Ожидается enabled/active у сокета, masked/inactive у семи
конкурентов и root/600 у сокета. Для masked/inactive systemctl обычно
возвращает ненулевой exit status; проверяйте сами значения, не меняйте
политику ради получения нуля.

Унаследованные настройки уже установленного узла могут не совпадать с
новым образом. **Только после явного решения перейти на управляемый путь**
локальный администратор может остановить и замаскировать соответствующие
конкурирующие службы на выбранном тестовом узле; это не автоматический
шаг helper:

~~~sh
run0 systemctl mask --now bootc-fetch-apply-updates.timer bootc-fetch-apply-updates.service \
  bootc-upgrade.timer bootc-upgrade.service rpm-ostreed-automatic.timer \
  rpm-ostreed-automatic.service upgrade-on-boot.service
~~~

На используемом узле заранее проверьте другие автоматические обновления
и запланируйте регулярные ручные проверки безопасности. Не включайте
остановленные конкурирующие службы одновременно с управляемым путём.

## Проверка, подготовка обновления и откат

Управляемый API доступен только администратору и на узле, где он включён
конфигурацией. GET /v1/os-update показывает ограниченное состояние;
POST /v1/os-update/check с пустым телом или {} проверяет обновление.
POST /v1/os-update/stage и POST /v1/os-update/rollback требуют
явного JSON {"confirm":true}, включённого режима обслуживания, полностью
остановленных управляемых VM, отсутствия активных портов, незавершённых
развёртываний и запускаемых по желаемому состоянию ячеек. Панель/CLI
показывает состояние и не подменяет эти проверки.

Проверка может обратиться к registry; подготовка загружает проверенный
образ и ставит его в очередь на следующий обычный reboot. Откат
подготавливает предыдущий совместимый deployment без удаления данных.
Администратор должен отдельно решить, когда перезагружаться. Если после
подготовки он вышел из режима обслуживания, перед перезагрузкой снова
включите его и штатно остановите нагрузки.
При неясном результате не повторяйте мутацию автоматически: сначала
проверьте фактический bootc статус, затем восстановите состояние.

При использовании этого пути не запускайте параллельно локальные команды.
Штатные аналоги bootc для самостоятельного **локального** управления, когда
управляемый путь не используется и канал уже настроен с проверкой подписей:

~~~sh
run0 bootc upgrade --check
run0 bootc upgrade
run0 bootc status --json
# После проверки staged digest и подготовки к простою: отдельно reboot.
# После успешного нового booted deployment — при необходимости:
run0 bootc rollback
run0 bootc status --json
# После проверки rollback queue: отдельно reboot.
~~~

Никогда не добавляйте --apply к этим шагам в автоматизированной проверке:
он может немедленно перезагрузить узел.

## Доказательство перехода на установленном тестовом узле

Сборка OCI/ISO и тесты helper не доказывают, что реальная установка
обновляется или откатывается. Используйте отдельную установленную
одноразовую машину или nested-KVM тестовую VM, не production.
Получите **два различных** ожидаемых OCI manifest digest из независимого
доверенного источника, не копируйте наблюдаемые значения с тестового узла.
Оба развёртывания должны относиться к одному подписанному каналу.

Скопируйте scripts/installed-update-acceptance.py из доверенного
проверенного коммита на тестовый узел. Он только читает bootc/systemd статус
и маркер текущего kernel boot; не обновляет, не откатывает, не перезагружает,
не меняет настройки и не обращается к registry.

~~~sh
# Подставьте независимые значения и точный текущий канал:
OLD='sha256:<старый-проверенный-64-hex>'
NEW='sha256:<новый-проверенный-64-hex>'
CHANNEL=home-beta
run0 python3 ./installed-update-acceptance.py --phase baseline --channel "$CHANNEL" \
  --old-digest "$OLD" --new-digest "$NEW" > os-baseline.json
~~~

Для каждого следующего этапа запишите boot_instance_sha256 из успешного
JSON предыдущего этапа в PREVIOUS и выполните:

~~~sh
run0 python3 ./installed-update-acceptance.py --phase update-staged --channel "$CHANNEL" \
  --old-digest "$OLD" --new-digest "$NEW" --previous-boot-marker "$PREVIOUS" > os-staged.json
~~~

| Этап | Перед наблюдением | Ожидается |
|---|---|---|
| baseline | Новый signed baseline, ничего не staged | booted OLD; обычный порядок загрузки |
| update-staged | Явно подготовить обновление через API | booted OLD, staged NEW, тот же kernel boot |
| updated | Отдельно перезагрузиться | booted NEW, rollback OLD, новый kernel boot |
| rollback-queued | Явно поставить прежний deployment в очередь через API | booted NEW, rollback OLD, rollbackQueued, тот же kernel boot |
| rolled-back | Отдельно перезагрузиться | booted OLD, rollback NEW, новый kernel boot |

Для остальных этапов заменяйте --phase, имя JSON-файла и PREVIOUS.
Скрипт проверяет поддерживаемый bootc v1/OSTree status. Несовпадение digest,
подписи origin, канала, порядка загрузки или ожидаемой
смены boot-маркера завершает тест ненулевым кодом. Сохраняйте каждый JSON
и отдельно ответ управляемого updater (без секретов).
Проверка режима containerPolicy подтверждает заявленную конфигурацию,
не повторяет криптографическую проверку registry. Нужен также реальный
успешный подписанный pull, а не лишь запланированная операция.

После каждого booted этапа выполните установленный
[installed-host acceptance](INSTALL-ACCEPTANCE.md), включая явно разрешённый
тест workload, и проверьте доступ к локальной консоли. Только их совместные
результаты могут подтвердить реальный update/rollback данного целевого узла.
Не утверждайте, что аппаратные или подписанные release-гейты закрыты
на основании тестов со смоделированными командами.

Регрессионные проверки без выполнения bootc:

~~~sh
python3 -B scripts/test-installed-update-acceptance.py
systemd-analyze verify systemd/ironcell-host-updater.socket systemd/ironcell-host-updater@.service
~~~
