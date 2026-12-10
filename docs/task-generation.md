# 扫描器任务生成策略

管理员可以在扫描器详情的“任务生成策略”中选择全局任务池、指定策略或关闭自动任务。策略库也可从运行设置的“自动扫描策略”进入。

## 目标范围

目标网段和包含 ASN 各自可留空，但至少填写一项；仅填写地理条件或排除条件不足以创建策略。只填 ASN 时，先通过 ASN 索引提取所选 ASN 的网段，再与平台授权网段求交；只填网段时，不限制 ASN；两者同时填写时取交集。

策略的目标网段必须与平台 `automatic_target.authorized_cidrs` / `ipv6_authorized_cidrs` 取交集。平台排除网段、策略排除网段、`0.0.0.0/8` 与 IPv4 映射 IPv6 范围始终排除。周期全局池开关与扫描器绑定独立；关闭全局池不会扩大或移除授权范围。

多个 ASN 取并集；ASN 与地理条件取交集。地理条件一行内部的国家、行政区和城市取交集，多行取并集。排除优先。指定的归属未知时不生成目标，不退化为不限制。

国家使用两位代码，行政区使用 MaxMind subdivision code，城市使用 GeoNames ID。地理归属是数据源的估计值，不代表精确物理位置；ASN 也不代表实时 BGP 路由。

同一份 ASN 数据库按需构建一次共享索引，预览与生成复用；数据库快照替换时重新建立索引。筛选使用本地 MMDB 的真实记录边界，对授权网段求交后切分任务。任务前缀是大小上限：较小的匹配网段不会扩大。单任务最多 65536 个地址；IPv6 默认前缀为 `/120`。复杂目录超过 200000 次边界访问或 20000 个结果块时，要求缩小范围，不返回部分成功的目录。

## 数据与更新

沿用服务配置的 MaxMind 目录：

- `GeoLite2-ASN.mmdb`：包含或排除 ASN 时必需。
- `GeoLite2-City.mmdb`：行政区、城市条件必需，也可提供国家条件。
- `GeoLite2-Country.mmdb`：仅筛选国家时优先使用，缺失时回退到 City；避免无关的城市记录边界增加筛选开销。

未使用的数据库不影响策略。缺失、解码失败或超过策略允许年龄的数据会阻止相应生成。生成服务检查本地文件变化，后台加载并验证后切换快照；更新失败保留原快照，原快照仍受年龄限制。建议通过原子文件替换更新完整 MMDB，不在原文件上持续覆盖写入。

每个任务记录策略版本、扫描器、目录快照、生成批次、扫描计划指纹及刷新参数。数据版本变化时重新建立覆盖进度，撤销未开始且目录已被替代的任务，成功历史仍抑制近期重复工作。

## 版本与绑定

首期每台扫描器一个绑定，同一策略可以复用到多台扫描器。进度、水位及状态按扫描器和地址族保存。

“保存新版本”只创建不可变版本，已有绑定保持原版本。“保存并应用到绑定扫描器”更新所有绑定，并撤销旧版本待执行任务。单台扫描器也可使用“使用最新版本”后保存设置。运行中的任务继续使用原执行参数；授权收回仍在领取、恢复、心跳和上传时重新检查。

暂停只停止补充，已入队任务可继续执行。关闭自动任务会阻止领取周期自动任务并撤销该扫描器的待执行策略任务。手动、搜索、监控等其他来源的任务保留原权限和调度语义。

指定策略任务只允许绑定扫描器领取，默认不接收共享全局周期任务，也不会因离线自动转交其他扫描器。可单独开启“空闲时接收全局自动任务”。专属扫描器的策略所有者须与其归属一致；策略管理接口仅对管理员开放。

## 预算、刷新与恢复

策略级与平台级的每日任务预算、每日地址预算默认均为 `0`，表示不限。配置非零值时，每台扫描器的预算由其两种地址族共用，按系统设置时区的自然日累计；平台非零预算由全部独立策略共用。撤销任务、修改版本、归档策略不会退回当日已生成预算。每日边界读取已保存的系统时区，独立于进程和数据库连接的时区，并遵循夏令时；修改系统时区后，下一次生成按新时区重新统计历史记录，不清空用量。

平台运行设置还提供 `scanner_daily_task_limit`（默认 0，不限）、`scanner_daily_address_limit`（默认 0，不限）与 `scanner_max_pending_tasks`（默认 1000），由所有独立策略共用。队列上限与单任务大小限制仍然生效，全局周期任务池的旧水位单独计算。已保存的非零预算和不可变策略版本不会自动覆盖。

顺序覆盖持续推进目录游标。智能刷新优先选择到期或退避结束的历史目标，再继续覆盖。相同授权主体、目标和有效计划共用成功刷新历史；同时存在的重叠自动任务也会抑制重复入队。失败按指数退避，最多一天；任务完成时使用保存的刷新参数。零发现的成功执行同样更新成功时间。

多进程通过事务锁和绑定状态检查避免重复补充，游标、任务、执行记录和预算记录原子提交。运行历史保留最近 90 天；执行历史与结果回执独立于可删除的任务保存。

## HTTP 接口

全部接口使用现有会话、CSRF 与访问控制。请求限制为 64 KiB。

| 方法和路径 | 用途 |
| --- | --- |
| `GET /api/task-generation/policies` | 策略库、最新版本及默认值 |
| `POST /api/task-generation/policies` | 创建策略，`expected_revision=0` |
| `PUT /api/task-generation/policies/{uuid}` | 保存新版本；可选 `apply_to_bindings` |
| `DELETE /api/task-generation/policies/{uuid}` | 按版本归档，关闭相关绑定 |
| `POST /api/task-generation/preview` | 无副作用范围预览 |
| `GET /api/task-generation/scanners/{uuid}` | 绑定、生效版本、队列、状态及最近 30 条运行记录 |
| `PUT /api/task-generation/scanners/{uuid}` | 按版本修改模式、绑定及暂停状态 |

策略写入体包含 `name`、`document`、`expected_revision`、`apply_to_bindings`。绑定写入体包含 `mode`（`global/custom/disabled`）、`policy_id`、`policy_revision`、`accept_global`、`paused`、`expected_revision`。非 custom 模式的策略字段必须为 null。

范围预览接收策略 document，返回精确任务数和地址数（十进制字符串）、目录快照、数据版本及最多 10 个样例。预览不代表预算预留或保证扫描器在线，实际入队会重新检查。

## 升级与验证

数据库初始化事务会运行 `source/database/migrate_task_generation.sql`；`init.sql` 同样包含新结构，迁移可重复执行。升级默认没有绑定记录，继续使用旧全局池。无需修改扫描器客户端协议或版本。

当前扫描配置支持端口发现与服务盘点。每个扫描器单个策略；多策略权重、独立多节点观测和按已有资产列表选择目标不属于本次接口。

验证命令：

```sh
cargo fmt --check
cargo clippy --locked --all-targets
cargo test --locked --lib
# 仅使用允许创建和删除隔离 schema 的测试数据库：
STORAGE_TEST_DATABASE_URL='<test database>' cargo test --locked --lib task_generation::tests -- --include-ignored
```

前端使用 `pnpm test:generation`、相关页面检查和 `pnpm build`。浏览器模拟接口检查与数据库集成测试应分别报告。

### 本地性能复测

以下测试仅解析本地数据、查询临时表或在独立 schema 中创建待执行任务，不连接扫描器，也不执行扫描。数据库账号须允许创建并删除测试 schema。先完成 Release 编译，再单线程运行，避免编译负载干扰采样：

```sh
cargo test --release --locked --lib task_generation::performance_tests --no-run
GENERATION_MMDB_DIRECTORY='<local MaxMind directory>' \
STORAGE_TEST_DATABASE_URL='<test database>' \
cargo test --release --locked --lib task_generation::performance_tests -- --ignored --nocapture --test-threads=1
```

输出 `generation_benchmark` JSON：ASN 索引首次构建耗时及进程常驻内存增量、5 个 ASN 及 2 组 ASN+国家条件各 20 次范围预览的 P50/P95、10000 次目标定位、10/50/100 台模拟扫描器补充及满队列检查耗时、10 万/100 万条历史记录下各 100 次预算查询耗时。首次构建每个数据库快照只发生一次，热预览仍包含目录重新编译；后台目录缓存命中会跳过该步骤。结果用于同机比较，不作为生产环境延迟承诺。
