# Registered projects

The Russian HTTPS administration panel includes **Проекты** under compute.
This is a read-only common inventory. Open the **Контейнеры** or **Стэки**
view for explicit existing actions; the project list never starts, deploys,
moves, deletes, observes a guest, or changes the stack metadata.

Authenticated Viewer, Operator and Admin may read GET /v1/projects.
The version-1 JSON response is derived from one registered-state read.
An exact persisted stack label forms a logical group; null denotes the
ungrouped display bucket. No new storage format or tenant boundary is
introduced. A group can span different cells and a cell can contain workloads
belonging to different groups. The per-cell count of workloads outside the
display group is a registry count, not proof of isolation.

Workload vCPU and memory sums describe recorded workload reservations, not
physical cell reservations or measured utilization. An unknown legacy vCPU
makes the entire group's vCPU total unknown. The named-volume count is
declaration only; neither mount metadata nor content is observed. Port count
and publication mode describe registered intent, not live DNAT or network
reachability. Runtime states are registered states, not fresh application
probes. Unknown statuses are explicitly unknown. No credentials, environment,
command arguments, raw last-error text, storage paths, PIDs or IPs are returned.

Pending admissions and retained owners without registered workloads appear
separately. Their project cannot be inferred from cell name or type. A pending
record may also retain a volume owner, so these lists are not disjoint usage
counters. This API never clears unknown or pending state. There is no group
mutation, implicit co-location, permission expansion or isolation exception.

The projection is bounded to 1024 registered workloads plus pending records
and 512 cells; an invalid, overflowing or orphaned registry, or a larger
inventory or response above 1 MiB returns HTTP 503 rather than partial information. Responses,
including authorization errors, are no-store. There is no polling, new guest
call, registry fetch, or automatic security observation. The search field
filters the local displayed snapshot only.

Tests exercise mixed stack and standalone records, unknown legacy CPU,
cross-group cell references, structured errors, pending/retained owners and
read-only Viewer authorization. Browser checks use a disposable daemon.

## Справочная выгрузка JSON

После загрузки «Проектов» кнопка «Скачать сводку JSON (не манифест)»
создаёт локальный файл с фиксированным именем
ironcell-project-inventory.json из текущего проверенного ответа.
Новый запрос к узлу не выполняется; фильтр на экране не меняет состав
выгрузки. В неё включаются все группы, отдельные ожидающие записи и
удерживаемые владельцы из этого ответа. Требуются текущая сессия,
подтверждённая роль Viewer/Operator/Admin и открытая та же страница.
Размер ограничен 1 МиБ плюс фиксированная небольшая обёртка.

Формат содержит schema_version: 1, kind: ironcell_project_inventory_report,
deployable: false и inventory (закрытая проекция существующего API).
Он не содержит исходных секретов, аргументов запуска, путей,
спецификаций запросов или хешей этих спецификаций. Имена нагрузок и
образы могут быть чувствительными, поэтому проверьте перед передачей.
Это справочная инвентаризация, не декларация стека, не доказательство
работоспособности и не резервная копия данных или конфигурации;
автоматического импорта нет. Полный исходный DeployContainerRequest
не сохраняется в реестре (например, команда, окружение, исходная
политика идентичности и добавленные capability отсутствуют);
хеш спецификации не позволяет восстановить эти значения.
