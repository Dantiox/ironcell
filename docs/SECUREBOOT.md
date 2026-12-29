# Secure Boot для IronCell на x86_64 с shim и GRUB

Для загрузки установленного ядра нужен сертификат secureblue в списке доверенных ключей shim (MOK) целевой машины. В проверенной сборке `2ab0ed8a` установщик использует ядро с подписью Fedora, а на диск попадает ядро с подписью secureblue. Поэтому возможна успешная установка и последующая ошибка GRUB `bad shim signature` до запуска ядра.

Регистрация MOK расширяет доверие ко всем образам, которые shim примет с этим ключом. Выполняйте её только на целевой машине. Для ВМ нужна собственная постоянная NVRAM с ключами Secure Boot и поддержкой Fedora shim. Повторно используйте тот же файл OVMF VARS на всех этапах. Ключи физического хоста не наследуются. Для подтверждения нужен доступ к экрану и клавиатуре до старта ОС.

Параметр `--ignore-keyring` важен при запуске из уже установленной IronCell. Ядро может знать свой встроенный сертификат даже при пустом списке MOK. В испытаниях сверяли `mokutil --list-enrolled` и `mokutil --sb-state` после полного перезапуска.

## До первого запуска или после ошибки GRUB

1. На целевой машине загрузите доверенный Fedora Live в режиме UEFI с включённым Secure Boot. Можно использовать уже установленную доверенную систему с shim. Подготовьте интерактивную консоль root, например через `run0`. Убедитесь, что `mokutil --sb-state` показывает `SecureBoot enabled`, а `mokutil --list-new` не содержит чужих ожидающих запросов.
2. Запустите следующий блок в этой консоли. Он использует локальный сертификат secureblue, если тот есть, иначе получает [сертификат из закреплённой ревизии secureblue](https://github.com/secureblue/secureblue/blob/17edb5547144ecbcf141e8b157e4da921cc3df58/files/system/usr/share/pki/akmods/certs/akmods-secureblue.der). SHA-256 DER для проверенной сборки равен `fb8491059eabecf332f6a9e01e3aa35f0832f2f4d43df3f6f5ce2dfdac0ba9a8`. При несовпадении остановитесь и проверьте, проводил ли проект ротацию ключа.

```bash
(
    set -euo pipefail
    test "$EUID" -eq 0
    test -d /sys/firmware/efi/efivars
    for cmd in mokutil sha256sum openssl mktemp timeout cmp find; do
        command -v "$cmd" >/dev/null
    done
    work=$(mktemp -d)
    cleanup() {
        find "$work" -maxdepth 1 -type f -name '*.der' -delete
        rmdir -- "$work"
    }
    trap cleanup EXIT
    cert=/usr/share/pki/akmods/certs/akmods-secureblue.der
    if [[ -r "$cert" ]]; then
        cp -- "$cert" "$work/key.der"
    else
        command -v curl >/dev/null
        rev=17edb5547144ecbcf141e8b157e4da921cc3df58
        curl --fail --silent --show-error --max-time 30 \
            -o "$work/key.der" \
            "https://raw.githubusercontent.com/secureblue/secureblue/$rev/files/system$cert" </dev/null
    fi
    fingerprint=fb8491059eabecf332f6a9e01e3aa35f0832f2f4d43df3f6f5ce2dfdac0ba9a8
    printf '%s  %s\n' "$fingerprint" "$work/key.der" | sha256sum --check -
    openssl x509 -inform DER -in "$work/key.der" -noout -subject -fingerprint -sha256
    (cd "$work" && timeout 10 mokutil --export </dev/null)
    enrolled=false
    for der in "$work"/MOK-*.der; do
        [[ -f "$der" ]] || continue
        if cmp -s "$work/key.der" "$der"; then enrolled=true; break; fi
    done
    if [[ "$enrolled" == true ]]; then
        echo 'Сертификат уже зарегистрирован.'
    else
        mokutil --ignore-keyring --import "$work/key.der"
        timeout 10 mokutil --list-new </dev/null
    fi
)
```

3. Если `mokutil --ignore-keyring --import` запросил пароль, задайте одноразовый пароль для этого действия и запомните его до перезагрузки. Проверьте, что ожидает регистрации только `CN=secureblue secureboot key`. Если запрос не ваш, прервите процедуру.
4. Перезагрузитесь через Fedora shim на том же компьютере. В MokManager выберите **Enroll MOK**, просмотрите сертификат, подтвердите **Continue → Yes**, введите заданный пароль и выберите **Reboot**. Если сертификат уже был зарегистрирован, этот этап пропускается.
5. Загрузите установленную IronCell или продолжите установку с ISO. Переустанавливать ОС после ошибки подписи обычно не требуется.

## Контроль в IronCell

```bash
set -euo pipefail
cert=/usr/share/pki/akmods/certs/akmods-secureblue.der
timeout 10 mokutil --sb-state </dev/null
(
    work=$(mktemp -d)
    trap 'find "$work" -maxdepth 1 -type f -name "MOK-*.der" -delete; rmdir -- "$work"' EXIT
    cd "$work"
    timeout 10 mokutil --export </dev/null
    for der in MOK-*.der; do
        if cmp -s "$cert" "$der"; then echo 'Сертификат зарегистрирован'; exit 0; fi
    done
    echo 'Ключ secureblue отсутствует в MOK' >&2
    exit 1
)
uname -r
```

Ожидаются `SecureBoot enabled`, подтверждение регистрации сертификата и версия ядра secureblue. Если запрос не появляется, проверьте запуск через shim, запись EFI-переменных и сохранность NVRAM. Смена файла VARS может потерять регистрацию.

Для независимой проверки подписи файла ядра на машине с `sbverify` укажите его путь в переменной `KERNEL`. Эти команды проверяют подпись именно относительно указанного сертификата. Состояние Secure Boot проверяется отдельно на целевой машине.

```bash
set -euo pipefail
cert=/usr/share/pki/akmods/certs/akmods-secureblue.der
timeout 15 sbverify --cert <(openssl x509 -inform DER -in "$cert") "${KERNEL:?Укажите путь к установленному vmlinuz}" </dev/null
```

[Рекомендации secureblue](https://secureblue.dev/post-install) описывают автоматическую регистрацию при штатной установке secureblue. В этой инструкции используется ручной запрос с собственным одноразовым паролем. Порядок подтверждения описан в [документации Red Hat о MOK и shim](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/8/html/managing_monitoring_and_updating_the_kernel/signing-a-kernel-and-modules-for-secure-boot_managing-monitoring-and-updating-the-kernel).
