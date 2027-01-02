# IronCell OS — Installation & First-Boot Guide

Этот документ проведёт тебя от скачанного `.iso` до работающего гипервизора, авто-запуска контейнеров в `cloud-hypervisor` microVM и удалённого управления по защищённому API с хоста.

---

## 1. Где взять готовый `amd64` ISO

Сначала выберите, какую сборку хотите проверять. Название ISO само по
себе не идентифицирует сборку: оно одинаковое у разных коммитов.

- **Релиз:** в [GitHub Releases](https://github.com/Dantiox/ironcell/releases)
  текущий workflow публикует prerelease `beta-latest` при сборке `main`
  либо prerelease по тегу `v*`. Это не означает, что ISO подписан или проверен
  на установленном узле. Старый релиз может не содержать новые функции.
- **Свежая тестовая сборка `feat/ironcell-roadmap`:** откройте
  [Actions → Build IronCell OS (OCI + amd64 ISO)](https://github.com/Dantiox/ironcell/actions/workflows/build.yml),
  выберите нужную успешную завершённую ручную сборку (обычный push
  в эту ветку ISO не собирает) и сверьте ветку, полный SHA
  коммита, номер запуска и попытку. В задании `Build secureblue OCI Image &
  Anaconda ISO` должны быть успешны `Package ISO and SHA256SUMS` и
  `Upload ISO Artifact`; `Push commit-tagged OCI candidate to GHCR (not promoted)`
  и `Publish verified installer release` для этой ветки пропускаются.
  Скачайте именно артефакт `ironcell-iso-x86_64` из этого запуска, а не
  архив бинарников или гостевого ядра. Срок хранения — 14 дней; более
  старый артефакт может отсутствовать. Не всякая успешная CI-проверка
  собирает ISO: отдельные KVM и build-only проверки его не публикуют.

Тестовая сборка — для отдельной одноразовой VM с nested KVM или
выделенного тестового диска, а не подтверждённое обновление установленной
ОС. Перед установкой прочтите [ограничения беты](BETA.md) и
[инструкцию Secure Boot](SECUREBOOT.md).

Для архива Actions, если ожидаемый SHA-256 архива получен отдельно из
метаданных выбранного артефакта, сравните его с результатом
`sha256sum /path/to/ironcell-iso-x86_64.zip` **до** распаковки.
Не путайте SHA-256 ZIP с SHA-256 входящего в него ISO или `SHA256SUMS.txt`.
В чистую папку извлеките только ожидаемые два файла: `ironcell-beta-x86_64.iso`
и `SHA256SUMS.txt`. Если состав отличается, остановитесь и перепроверьте
выбранный артефакт. Релиз может содержать части ISO вместо целого файла;
проверка и сборка таких частей описаны ниже.

Положите ISO (или **все** части ISO) и `SHA256SUMS.txt` в отдельную пустую папку. Из доверенной копии исходников проверьте набор до установки или сборки частей:

```bash
python3 scripts/verify-release-assets.py /path/to/bundle
```

Проверка SHA-256 подтверждает целостность относительно манифеста, но не подлинность релиза. При наличии независимо полученного доверенного SHA-256 самого манифеста передайте `--manifest-sha256`. Для сборки частей и ограничений см. [RELEASE-INTEGRITY.md](RELEASE-INTEGRITY.md).

После установки с тестового носителя выполните отдельно проверки из
[INSTALL-ACCEPTANCE.md](INSTALL-ACCEPTANCE.md) на одноразовом узле.
Для полной проверки установленного образа нужен независимо ожидаемый
OCI manifest digest bootc. Если его нет, полная приёмка остаётся
неподтверждённой: не подставляйте вместо него SHA-256 ZIP/ISO, локальный
ID образа или digest, уже наблюдённый на самом установленном узле.
Успешная сборка ISO или KVM-тест на GitHub Actions сам по себе не доказывает
успешную установку, Secure Boot или возможность обновления/отката.
Артефакт Actions не публикует подписанный OCI-канал. Не переключайте
установленный bootc на произвольный тег и не отключайте проверку подписей;
см. [поддерживаемый путь обновления](OS-UPDATE.md).

---

## 2. Требования к тестовой виртуалке (`amd64`)

Чтобы внутри IronCell реально запускались `cloud-hypervisor` microVM, **обязательно включи nested virtualization (KVM проброс внутрь VM)**:

- **vCPU:** минимум `2` (рекомендуется `4`), режим `host-passthrough` / `-cpu host`.
- **RAM:** минимум `4 GiB` (рекомендуется `6–8 GiB` для нескольких microVM).
- **Диск:** минимум `20 GiB` (лучше `30+ GiB`, virtio-blk).
- **Firmware:** UEFI (OVMF) или BIOS.
- **Сеть:** NAT с пробросом портов на хост:
  - `9443/tcp` → `9443/tcp` (IronCell HTTPS API для теста `ironcell-tui` с хоста!)
  - `2222/tcp` → `22/tcp` (опционально, SSH)
  - `8080/tcp` → `8080/tcp` (пример порта контейнера)

### Пример запуска тестовой VM (QEMU на хосте — внутри самого IronCell QEMU нет)

```bash
qemu-img create -f qcow2 ironcell-disk.qcow2 30G

qemu-system-x86_64 \
  -enable-kvm -cpu host -smp 4 -m 6192 \
  -cdrom ironcell-beta-x86_64.iso \
  -drive file=ironcell-disk.qcow2,if=virtio,format=qcow2 \
  -boot order=d \
  -nic user,model=virtio-net-pci,hostfwd=tcp:127.0.0.1:9443-:9443,hostfwd=tcp:127.0.0.1:2222-:22,hostfwd=tcp:127.0.0.1:8080-:8080 \
  -nographic
```

> **Примечание:** если запускаешь в VirtualBox / VMware / libvirt (virt-manager) — обязательно включи галочку *"Enable Nested VT-x/AMD-V"* (или `host-passthrough` в libvirt). Без `/dev/kvm` сама ОС, API и TUI всё равно заработают, но `cloud-hypervisor` честно сообщит об отсутствии `/dev/kvm`.

---

## 3. Установка с ISO (bare-metal-подобный режим)

ISO собран через `bootc-image-builder --type anaconda-iso`:

1. При загрузке выбери установку IronCell OS.
2. В Anaconda (текстовом или графическом режиме):
   - Выбери целевой диск (напр., `vda` / `sda`) и автоматическую разметку (или свою с отдельным `/boot` ext4 и `/` btrfs).
   - Создай администратора (например, `admin`) и добавь его в группу `wheel` (рекомендуется залочить `root` и задать пароль или SSH-ключ).
   - Запусти установку и перезагрузись (вынув ISO / сменив порядок загрузки на диск).

---

## 4. Первый вход и мастер `ironcell-setup` (в духе `archinstall`)

При обычном интерактивном входе в Bash системный профиль IronCell
использует стандартное приглашение Fedora `[user@hostname directory]$`,
если Bash всё ещё показывает своё исходное `bash-5.x$`.
Личные настройки `~/.bash_profile` и `~/.bashrc`, собственный
`PS1`/`PROMPT_COMMAND`, приглашение root и неинтерактивные сеансы
не изменяются. Системный fallback находится в
`/etc/profile.d/90-ironcell-login-prompt.sh`; он применяется при
следующем обычном входе после обновления образа.

Если в установленной системе по-прежнему видно `bash-5.x$`, проверь
в текущей оболочке, не запущена ли она без системных startup-файлов:

```bash
printf 'Bash: %s\n' "${BASH_VERSION:-not-bash}"
shopt -q login_shell && printf 'login shell\n'
printf 'PS1: %q\n' "${PS1-}"
ls -l /etc/profile /etc/profile.d/90-ironcell-login-prompt.sh
```

Эта настройка не меняет имя узла и не требует редактирования домашних
каталогов. Если оболочка явно запущена с `--noprofile`, системный
профиль не будет загружен; обычный повторный вход (или
`exec bash --login`) загружает его при наличии файла.

После первой загрузки и логина выполни:

```bash
run0 ironcell-setup
```

Мастер пошагово проведёт по настройке:
1. **Preflight-проверка:** наличие `/dev/kvm`, `cloud-hypervisor`, гостевого ядра `vmlinux`, `rootfs.ext4`, `hypervisor-fw` и **отсутствие `qemu-system-x86_64`**.
2. **Имя ноды (`node_name`).**
3. **Удалённый HTTPS API:** явное включение слушателя (по умолчанию выключен) и нестандартный порт (по умолчанию **`9443`**).
4. **Параметры явного общего размещения и проверенных стеков:** RAM для общей microVM (`shared_memory_mib`, дефолт `1024`) и максимум контейнеров на одну общую ячейку (`shared_max_containers`, дефолт `6`).
5. **Авто-проброс портов `nftables`:** вкл/выкл (`auto_port_forward`).
6. Запись `/etc/ironcell/config.toml` с правами `0600` и запуск `ironcelld.service`.

В конце мастер напечатает команду для удалённого подключения с хоста, SHA-256 fingerprint TLS-сертификата и путь к одноразовому bootstrap-токену.

---

## 5. Проверка готовности и первый деплой контейнеров

```bash
# Статус ноды, проверки KVM и отсутствия QEMU
run0 ironcellctl status

# Посмотреть SHA-256 fingerprint сертификата и первичный bootstrap-токен
run0 ironcellctl token info

# Запустить TUI-админку (работает строго через REST API)
run0 ironcell-tui

# Проверить план группы контейнеров; изучить возвращённый plan_digest
run0 ironcellctl stack /usr/share/doc/ironcell/stack.example.toml --plan
# После проверки заменить DIGEST точным значением из плана
run0 ironcellctl stack /usr/share/doc/ironcell/stack.example.toml --apply-plan DIGEST

# Одиночный контейнер: Auto выделяет отдельную изолированную микроВМ.
run0 ironcellctl container deploy \
  --name web \
  --image docker.io/nginx/nginx-unprivileged@sha256:eacb615ec4fa54e6b5d0781606f43b015fcee40016a309be63f22b41464d0ec8 \
  --user 101:101 \
  --port 8080:8080/tcp
```

---

Общее размещение требует явного выбора и допустимого профиля нагрузки. Группировка по `stack` выполняется только через проверенный план стека; прямой Auto не объединяет контейнеры. Для общего размещения нужны числовые UID:GID, оба ненулевые, без дополнительных capabilities, переменных окружения, томов и признака чувствительности, в пределах лимитов риска и памяти. Новые нагрузки с объявленными в образе VOLUME требуют точных явных управляемых заявок на эти пути внутри изолированной микроВМ. Тома не создаются скрыто.

## 6. Подключение с хоста к проброшенному API (`:9443`)

При настройке явно включи HTTPS и выбери IP доверенного интерфейса управления; по умолчанию доступ только через Unix-сокет.

1. Внутри VM узнай `tls_fingerprint_sha256` и токен:
   ```bash
   run0 ironcellctl token info
   ```
2. На хосте (где проброшен порт `9443`):
   ```bash
   ironcell-tui \
     --api-url https://127.0.0.1:9443 \
     --token "ic_..." \
     --tls-pin "AA:BB:CC:..."
   ```
3. Или через `ironcellctl`:
   ```bash
   IRONCELL_API_URL=https://127.0.0.1:9443 \
   IRONCELL_TOKEN="ic_..." \
   IRONCELL_TLS_PIN="AA:BB:CC:..." \
   ironcellctl status
   ```
4. После успешной проверки рекомендуется ротировать первичный bootstrap-токен (старый файл удалится, на диске останется только SHA-256 хеш):
   ```bash
   run0 ironcellctl token rotate
   ```

---

## 7. Декларативная установка и справочник конфигов

Поддерживаются **два** декларативных уровня:

### А. Декларативный конфиг гипервизора (`/etc/ironcell/config.toml`)

Можно применить сразу командой:

```bash
run0 ironcell-setup --import /path/to/ironcell.toml
```

Полный шаблон: [config/ironcell.example.toml](../config/ironcell.example.toml).

| Секция / ключ | Тип | Дефолт | Назначение |
|---|---|---|---|
| `node_name` | string | `"ironcell-node"` | Имя узла в API/TUI/TLS SAN. |
| `state_dir` | path | `"/var/lib/ironcell"` | Хранилище дисков microVM и `state.json`. |
| `audit_log_path` | path | `"/var/log/ironcell/audit.jsonl"` | Путь к JSONL-журналу аудита (NIST AU-2/AU-3). |
| `api.unix_socket` | path | `"/run/ironcell/api.sock"` | Локальный Unix-сокет (`0660`). |
| `api.listen_tcp` | bool | `false` | Включить ли HTTPS-слушатель для удалённого доступа. |
| `api.tcp_addr` | string | `"127.0.0.1:9443"` | Адрес и нестандартный порт HTTPS API. |
| `api.tls_cert` / `api.tls_key` | path | `/etc/ironcell/tls/{cert,key}.pem` | Автогенерируемые ECDSA P-256 сертификат и ключ (`0600`). |
| `api.max_body_bytes` | int | `1048576` | Макс. размер HTTP-тела запроса (1 MiB). |
| `api.rate_limit_per_min` | int | `180` | Лимит запросов в минуту на IP (только TCP). |
| `auth.token_hash_file` | path | `"/etc/ironcell/auth/token.sha256"` | SHA-256 хеш активного Bearer-токена (`0600`). |
| `auth.bootstrap_token_file` | path | `"/etc/ironcell/auth/bootstrap-token"` | Одноразовый файл с токеном первого запуска (`0600`). |
| `auth.trust_unix_socket` | bool | `false` | Если `true`, доверяет правам `0660` Unix-сокета без Bearer-токена. TCP **всегда** требует токен. |
| `runtime.cloud_hypervisor_bin` | path | `"/usr/bin/cloud-hypervisor"` | Статический бинарник Cloud Hypervisor. |
| `runtime.guest_kernel` | path | `"/usr/share/ironcell/guest/vmlinux"` | Гостевое ядро для microVM. |
| `runtime.guest_rootfs` | path | `"/usr/share/ironcell/guest/rootfs.ext4"` | Базовый образ rootfs с `podman` и `ironcell-guestd`. |
| `network.bridge_name` | string | `"irbr0"` | Хостовый мост для microVM. |
| `network.bridge_cidr` | string | `"10.77.0.1/24"` | IP/подсеть шлюза. |
| `network.nft_table` | string | `"ironcell"` | Выделенная таблица `nftables`. |
| `network.auto_port_forward` | bool | `true` | Автоматически создавать DNAT-правила при публикации портов. |
| `placement.shared_vcpus` | int | `2` | vCPU на одну общую microVM. |
| `placement.shared_memory_mib` | int | `1024` | RAM (MiB) на одну общую microVM. |
| `placement.shared_max_containers` | int | `6` | Макс. контейнеров в одной общей microVM. |
| `placement.isolate_risk_threshold` | int | `40` | Порог `risk_score` для авто-изоляции в отдельную VM. |
| `placement.isolate_memory_threshold_mib` | int | `512` | Порог RAM для авто-изоляции в отдельную VM. |

### Б. Декларативная unattended-установка ISO (`bootc-image-builder` Kickstart)

Готовый шаблон лежит в [disk_config/iso-declarative.example.toml](../disk_config/iso-declarative.example.toml):
- Скопируй его в `disk_config/iso.toml`.
- Укажи свой диск (`ignoredisk --only-use=vda`), при желании включи LUKS (`--encrypted --passphrase=...`), подставь свой SSH-ключ (`sshkey --username=admin "..."`) и параметры `/etc/ironcell/config.toml` в блоке `%post`.
- **Не добавляй** `ostreecontainer` вручную — `bootc-image-builder` подставляет его сам.
- Запусти workflow сборки ISO в GitHub Actions (или локально на x86_64 Linux с `podman`).

## Диагностика первого запуска

- Проверяйте `run0 ironcellctl cell list` и `run0 ironcellctl container list` после запуска стека. При ошибке загрузки VM останется в списке со статусом `degraded`. Для повторной попытки после устранения причины выполните `run0 ironcellctl cell stop ИМЯ` и `run0 ironcellctl cell start ИМЯ`.
- Вывод Cloud Hypervisor пишется в `/var/lib/ironcell/vms/ИМЯ/console.log`, последовательная консоль гостя — в `serial.log` рядом с ним. Новый диск расширяется до `disk_gib` при создании. Существующие диски сохраняют прежний размер и версию агента.
- Для проверки проброса на машине, с которой запускается тестовая VM, выполните `curl -f http://127.0.0.1:8080/` после запуска веб-контейнера и настройки NAT. Внутри гостя используется `pasta`, поскольку в [конфигурации ядра](https://github.com/cloud-hypervisor/linux/blob/ch-release-v7.2.8-20261223/arch/x86/configs/ch_defconfig) отключены bridge и Netfilter.
- Применение настроек перезапускает службу и может остановить работающие VM. Автовосстановления контейнеров после перезагрузки пока нет. При смене порта API отдельно проверьте правила firewalld и проброс порта на внешнем хосте.

## Автоматизированный приёмочный тест после установки

На отдельном тестовом узле после установки и перезагрузки используйте [протокол installed-host acceptance](INSTALL-ACCEPTANCE.md). Он различает безопасную проверку готовности и явно разрешённый тест временной microVM, контейнера, публикации порта и удаления тестовых ресурсов. Обычная сборка ISO или KVM-тест на Ubuntu не заменяют эту проверку.
