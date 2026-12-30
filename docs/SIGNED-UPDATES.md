# Проверка подписанного образа обновления (IC-07)

IronCell использует bootc и отдельный публичный ключ Sigstore для
`ghcr.io/dantiox/ironcell`. Перед продвижением образа в канал требуется
независимо проверить подпись **на точном digest манифеста в реестре**.
Локальный ID образа, Git commit SHA и тег канала не являются таким digest.

## Проверка кандидата

На отдельной одноразовой Linux-машине с установленными Skopeo, Python 3 и
util-linux используйте доверенный checkout IronCell. Полный образ будет
прочитан по HTTPS и загружен во временный каталог, но не распакован,
запущен, установлен или опубликован.

```bash
python3 scripts/verify-signed-update.py -- "$REGISTRY_MANIFEST_DIGEST"
```

Переменная задаётся независимо полученным `sha256:` с 64 строчными
шестнадцатеричными символами. Принимается только этот формат, не тег, не
произвольный registry/repository. Образ должен быть публично доступен:
инструмент специально не читает пользовательские учётные данные, токены,
локальную конфигурацию зеркал или разрешающие исключения доверия.

Проверка:

1. Запрашивает неизменяемый манифест по digest и самостоятельно проверяет
   его SHA-256. Индекс нескольких архитектур не принимается: текущий
   штатный образ IronCell одинарный Linux/amd64.
2. Ограничивает манифест 1 МиБ, до 1024 слоёв, до 12 ГиБ один слой и
   до 24 ГиБ суммарный заявленный объём сжатых blobs; внешние URL слоёв
   запрещены. Перед копированием проверяет запас диска не менее суммы
   объёмов, крупнейшего слоя и 2 ГиБ. Индивидуальные файлы также
   ограничиваются prlimit; системная квота диска остаётся ответственностью
   проверяющей машины. Таймауты запросов: 2 и 35 минут.
3. Использует `skopeo copy` с временной политикой default-deny,
   `sigstoreSigned`, именно исходным публичным ключом из доверенного
   checkout, `matchRepository` и включённым поиском Sigstore attachments.
   TLS-проверка обязательна; policy установленной ОС не изменяется.
4. После криптографической проверки и загрузки требует тот же
   manifest digest без преобразования, проверяет digest и размер
   подписанного конфигурационного blob, архитектуру `linux/amd64`
   и маркировку `containers.bootc=1`. Произвольный OCI-индекс, другой
   ключ/репозиторий и отсутствующая либо подменённая подпись отвергаются.

На успехе stdout содержит JSON-отчёт с digest манифеста, digest конфигурации,
SHA-256 файла публичного ключа и именем проверенного репозитория.
На ошибке ненулевой exit code; сетевой сбой не считается проверенной
отрицательной подписью. Сырые ответы реестра и вывод Skopeo не
публикуются в журнале. Временный каталог удаляется после выполнения.

Для публичного кандидата можно вручную запустить workflow
**Verify signed IronCell update candidate** с этим digest (на ветке,
где присутствует workflow). Он имеет только `contents: read`, не
выполняет login, не создаёт подписи и не повышает тег, а сохраняет
JSON-отчёт как artifact после успешной проверки. Локальные fixture-тесты:

```bash
python3 -B scripts/test-signed-update.py
python3 -B scripts/test-signed-update-crypto.py
```

Второй тест использует настоящий Skopeo, временные ключи и локальный
loopback TLS-реестр: положительная подпись, отсутствие подписи, неверный
ключ, неверная identity, неверный digest и повреждённая подпись. Это
отдельный тестовый trust root, не ключ IronCell, и ничего не отправляется
в публичные реестры. По завершении ключи и артефакты удаляются.

## Ворота выпуска

Уполномоченный издатель должен отдельно загрузить кандидат, установить
его неизменяемый registry manifest digest и подписать этот digest
**имеющимся** приватным ключом, соответствующим встроенному публичному
ключу. Подпись должна быть в формате Sigstore attachments,
который умеет читать установленный `containers/image`; подпись,
существующая только в несовместимом формате OCI referrers, не проходит
этот gate. Для проверки выбирается уже опубликованный неизменяемый
кандидат, не неподписанный целевой тег.

После независимой проверки, доверенного контроля build/provenance
и установочных/обновительных испытаний на отдельном узле издатель может
продвинуть **этот же** digest в утверждённый канал. После продвижения
следует независимо сравнить digest тега с проверенной записью; не
переиспользовать отчёт для изменившегося тега. Нужны branch/tag/package
protections и сериализация promotion. Только доверенная политика
издателя определяет, какая версия допустима: `matchRepository`
подтверждает принадлежность подписи данному репозиторию, но не
предотвращает подстановку другого подписанного digest в mutable tag.

Эта утилита не подписывает, не продвигает и не публикует релизы, не меняет
настройки доверия и не утверждает, что доступно подписанное обновление.
Она не заменяет проверку установленной эффективной политики bootc
(включая tag-specific overrides), Secure Boot или защите rollback /
`/var`. Кроме того, собственное требование secureblue к SLSA provenance
для его образов не является эквивалентом подписи репозитория IronCell.
Для IronCell остаётся отдельный gate доверенной SLSA/build provenance,
негативного теста установленного bootc и реального A→B→A upgrade/rollback.

### Ручной процесс издателя (не выполняется проверяющим workflow)

Следующие действия предназначены только уполномоченному администратору
публичных релизов, на отдельном защищённом signer/publisher. Не запускать
на установленном IronCell и не помещать приватный ключ в checkout, OCI,
CI artifacts или журналы. Используйте актуальную проверенную версию
Cosign с legacy-attachment поддержкой, например исправленную линию v3.1.x;
см. [официальный формат подписи](https://docs.sigstore.dev/cosign/signing/signing_with_containers/)
и [release notes Cosign](https://github.com/sigstore/cosign/releases).
Не понижайте версию до уязвимой ради совместимости.

Сначала кандидат с полным Git commit SHA публикуется без обновления
`latest`/`home-beta`. Издатель записывает registry digest, а не image ID
из локального Podman. При повторном build того же commit не заменяйте
уже рассмотренный подписанный кандидат.

На signer после проверки происхождения и принятия точного digest:
```bash
set -euo pipefail
repo=ghcr.io/dantiox/ironcell
[[ "$REGISTRY_MANIFEST_DIGEST" =~ ^sha256:[0-9a-f]{64}$ ]]
ref="$repo@$REGISTRY_MANIFEST_DIGEST"
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT

# IRONCELL_SIGNER_KEY указывает на уже авторизованный существующий ключ/KMS.
# Сначала убедиться, что его публичная часть точно соответствует shipped key.
cosign public-key --key "$IRONCELL_SIGNER_KEY" >"$tmp/signer.pub"
openssl pkey -pubin -in "$tmp/signer.pub" -outform DER >"$tmp/signer.der"
openssl pkey -pubin \
  -in rootfs/usr/share/pki/containers/ironcell-home.pub \
  -outform DER >"$tmp/expected.der"
test -s "$tmp/signer.der"
cmp "$tmp/signer.der" "$tmp/expected.der"

unset COSIGN_REPOSITORY
# Для bootc/containers-image требуется читаемая legacy Sigstore attachment.
# Не обходить TLS и не отключать прозрачность ради успешного результата.
cosign sign --key "$IRONCELL_SIGNER_KEY" --new-bundle-format=false "$ref"
```

Эта команда меняет реестр, поэтому не запускается в проверяющем workflow.
Если используемый signer выдаёт только новый referrer/bundle, остановитесь:
формат должен пройти независимую проверку выше, а не стать причиной
ослабления установленной policy. После подписания используйте отдельную
машину/ручной workflow для `verify-signed-update.py` с точным digest.

Только после положительной проверки, испытаний, одобрения выпуска и
внешней блокировки конкурентной записи тега publisher продвигает
проверенный digest. Пример для `home-beta` (для утверждённого stable
вместо этого выберите `latest`; нельзя произвольный тег):

```bash
set -euo pipefail
repo=ghcr.io/dantiox/ironcell
channel=home-beta
[[ "$REGISTRY_MANIFEST_DIGEST" =~ ^sha256:[0-9a-f]{64}$ ]]
[[ "$channel" == home-beta || "$channel" == latest ]]
test -r "$PUBLISHER_AUTH_FILE"  # отдельный защищённый файл авторизованного publisher
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
key=$(realpath rootfs/usr/share/pki/containers/ironcell-home.pub)
python3 - "$key" "$tmp/policy.json" <<'PY'
import json
import sys
from pathlib import Path
Path(sys.argv[2]).write_text(json.dumps({
  "default": [{"type": "reject"}],
  "transports": {"docker": {"ghcr.io/dantiox/ironcell": [{
    "type": "sigstoreSigned",
    "keyPath": sys.argv[1],
    "signedIdentity": {"type": "matchRepository"}
  }]}}
}))
PY
printf 'unqualified-search-registries = []\ncredential-helpers = ["containers-auth.json"]\n' \
  >"$tmp/registries.conf"
# Повторное криптографическое применение source policy во время копирования.
# --remove-signatures лишь не переносит attachments в destination manifest;
# существующая подпись digest в том же repository не удаляется.
skopeo --policy "$tmp/policy.json" \
  --registries.d rootfs/usr/share/containers/registries.d \
  --registries-conf "$tmp/registries.conf" \
  copy --preserve-digests --remove-signatures \
  --src-tls-verify=true --dest-tls-verify=true \
  --src-authfile "$PUBLISHER_AUTH_FILE" --dest-authfile "$PUBLISHER_AUTH_FILE" \
  "docker://$repo@$REGISTRY_MANIFEST_DIGEST" "docker://$repo:$channel"

actual=$(skopeo --registries-conf "$tmp/registries.conf" inspect --raw \
  --authfile "$PUBLISHER_AUTH_FILE" --tls-verify=true "docker://$repo:$channel" \
  | sha256sum | cut -d' ' -f1)
test "sha256:$actual" = "$REGISTRY_MANIFEST_DIGEST"
```

Затем независимый verifier повторно подтверждает тот же публичный digest.
Не автоматизируйте rollback тега при неоднозначной сетевой ошибке:
сначала проверьте состояние registry и решение издателя, поскольку
изменение mutable tag может уже состояться.
