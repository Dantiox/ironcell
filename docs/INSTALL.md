# IronCell OS — Installation & First-Boot Guide

Этот документ проведёт тебя от скачанного `.iso` до работающего гипервизора, авто-запуска контейнеров в `cloud-hypervisor` microVM и удалённого управления по защищённому API с хоста.

---

## 1. Где взять готовый `amd64` ISO

Готовый установочный образ собирается автоматически в GitHub Actions:
- Открой репозиторий `https://github.com/Dantiox/ironcell`.
- **Вариант А (целый ISO сразу):** вкладка **Actions** → последний зелёный run → artifact **`ironcell-iso-x86_64`** (или через CLI: `gh run download -R Dantiox/ironcell -n ironcell-iso-x86_64`).
- **Вариант Б (Releases, без срока хранения):** вкладка **Releases** → `alpha-latest`. Так как ISO (~2.5 GiB) превышает лимит GitHub Releases в 2 GiB на один файл, он выложен частями `.part.00`, `.part.01` + `SHA256SUMS.txt`. Склей и проверь:

```bash
cat ironcell-alpha-x86_64.iso.part.* > ironcell-alpha-x86_64.iso
sha256sum -c SHA256SUMS.txt
```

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
  -cdrom ironcell-alpha-x86_64.iso \
  -drive file=ironcell-disk.qcow2,if=virtio,format=qcow2 \
  -boot order=d \
  -nic user,model=virtio-net-pci,hostfwd=tcp::9443-:9443,hostfwd=tcp::2222-:22,hostfwd=tcp::8080-:8080 \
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

После первой загрузки и логина выполни:

```bash
sudo ironcell-setup
```

Мастер пошагово проведёт по настройке:
1. **Preflight-проверка:** наличие `/dev/kvm`, `cloud-hypervisor`, гостевого ядра `vmlinux`, `rootfs.ext4`, `hypervisor-fw` и **отсутствие `qemu-system-x86_64`**.
2. **Имя ноды (`node_name`).**
3. **Удалённый HTTPS API:** включение слушателя и нестандартный порт (по умолчанию **`9443`**).
4. **Параметры авто-размещения:** RAM для общей microVM (`shared_memory_mib`, дефолт `1024`) и максимум контейнеров на одну общую ячейку (`shared_max_containers`, дефолт `6`).
5. **Авто-проброс портов `nftables`:** вкл/выкл (`auto_port_forward`).
6. Запись `/etc/ironcell/config.toml` с правами `0600` и запуск `ironcelld.service`.

В конце мастер напечатает команду для удалённого подключения с хоста, SHA-256 fingerprint TLS-сертификата и путь к одноразовому bootstrap-токену.

---

## 5. Проверка готовности и первый деплой контейнеров

```bash
# Статус ноды, проверки KVM и отсутствия QEMU
sudo ironcellctl status

# Посмотреть SHA-256 fingerprint сертификата и первичный bootstrap-токен
sudo ironcellctl token info

# Запустить TUI-админку (работает строго через REST API)
sudo ironcell-tui

# Закинуть пачку контейнеров — microVM и DNAT-пробросы поднимутся сами
sudo ironcellctl stack /usr/share/doc/ironcell/stack.example.toml

# Или одиночный контейнер с автоопределением размещения:
sudo ironcellctl container deploy \
  --name web \
  --image docker.io/library/nginx:alpine \
  --cap-add CHOWN,SETUID,SETGID,FOWNER \
  --port 8080:80/tcp
```

---

## 6. Подключение с хоста к проброшенному API (`:9443`)

1. Внутри VM узнай `tls_fingerprint_sha256` и токен:
   ```bash
   sudo ironcellctl token info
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
   sudo ironcellctl token rotate
   ```

---

## 7. Декларативная установка и справочник конфигов

Поддерживаются **два** декларативных уровня:

### А. Декларативный конфиг гипервизора (`/etc/ironcell/config.toml`)

Можно применить сразу командой:

```bash
sudo ironcell-setup --import /path/to/ironcell.toml
```

Полный шаблон: [config/ironcell.example.toml](../config/ironcell.example.toml).

| Секция / ключ | Тип | Дефолт | Назначение |
|---|---|---|---|
| `node_name` | string | `"ironcell-node"` | Имя узла в API/TUI/TLS SAN. |
| `state_dir` | path | `"/var/lib/ironcell"` | Хранилище дисков microVM и `state.json`. |
| `audit_log_path` | path | `"/var/log/ironcell/audit.jsonl"` | Путь к JSONL-журналу аудита (NIST AU-2/AU-3). |
| `api.unix_socket` | path | `"/run/ironcell/api.sock"` | Локальный Unix-сокет (`0660`). |
| `api.listen_tcp` | bool | `true` | Включить ли HTTPS-слушатель для удалённого доступа. |
| `api.tcp_addr` | string | `"0.0.0.0:9443"` | Адрес и нестандартный порт HTTPS API. |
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

- Проверяйте `sudo ironcellctl cell list` и `sudo ironcellctl container list` после запуска стека. При ошибке загрузки VM останется в списке со статусом `degraded`. Для повторной попытки после устранения причины выполните `sudo ironcellctl cell stop ИМЯ` и `sudo ironcellctl cell start ИМЯ`.
- Вывод Cloud Hypervisor пишется в `/var/lib/ironcell/vms/ИМЯ/console.log`, последовательная консоль гостя — в `serial.log` рядом с ним. Новый диск расширяется до `disk_gib` при создании. Существующие диски сохраняют прежний размер и версию агента.
- Для проверки проброса на машине, с которой запускается тестовая VM, выполните `curl -f http://127.0.0.1:8080/` после запуска веб-контейнера и настройки NAT. Внутри гостя используется `slirp4netns`, поскольку в [конфигурации ядра](https://github.com/cloud-hypervisor/linux/blob/ch-release-v7.2.8-20261223/arch/x86/configs/ch_defconfig) отключены bridge и Netfilter.
- Применение настроек перезапускает службу и может остановить работающие VM. Автовосстановления контейнеров после перезагрузки пока нет. При смене порта API отдельно проверьте правила firewalld и проброс порта на внешнем хосте.
