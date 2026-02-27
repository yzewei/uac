# UAC API 合约检查清单（TDD 基线）

该清单定义了实现必须满足的对外契约，测试用例名中的 ID 与本清单一一对应。

## 1. API/ABI 接口面

- `API_001`：`uac_create` 在必填指针为 `NULL` 时返回 `UAC_STATUS_BAD_ARG`。
- `API_002`：`uac_create` 在 `struct_size` / `api_version` 非法时返回 `UAC_STATUS_BAD_ARG` 或 `UAC_STATUS_UNSUPPORTED`。
- `API_003`：`uac_lookup` 在输出参数指针为 `NULL` 时返回 `UAC_STATUS_BAD_ARG`。
- `API_004`：`uac_release` 在 `UAC_INVALID_HANDLE` 时返回 `UAC_STATUS_BAD_ARG`。

## 2. 核心语义（lookup/store）

- `SEM_001`：空缓存执行 lookup 必须返回 `UAC_STATUS_MISS`。
- `SEM_002`：同一 `uac_key_t` 执行 `store -> lookup` 必须返回 `UAC_STATUS_HIT`。
- `SEM_003`：任一 key 字段不一致必须返回 `UAC_STATUS_MISS`。
- `SEM_004`：lookup 命中时必须返回非空代码指针、有效 `size`、且 `handle` 不为无效值。

## 3. 并发契约

- `CONC_001`：同一 key 并发 store/read 不得崩溃、死锁或触发数据竞争。
- `CONC_002`：读者不得观察到撕裂数据（提交后的可见性必须原子化）。
- `CONC_003`：不同 key 的并发操作必须相互隔离。
- `CONC_004`：高并发流量下执行 destroy 必须安全，不得引发 UAF。

## 4. 生命周期 / UAF 防护

- `LIFE_001`：lookup 返回的视图在对应 `uac_release` 前必须保持可读。
- `LIFE_002`：覆盖同一 key 时，不得提前失效仍被持有的旧 handle 视图。
- `LIFE_003`：每次 HIT 产生的 handle 必须恰好 release 一次；重复 release 应返回 `UAC_STATUS_BAD_STATE`（或实现文档声明的更严格错误码）。
- `LIFE_004`：跨线程 release（A 线程获取，B 线程释放）必须安全。

## 5. 持久化与文件系统错误传播

- `IO_001`：写路径故障注入应返回 `UAC_STATUS_IO_ERR`。
- `IO_002`：`fsync/rename` 故障注入应返回 `UAC_STATUS_IO_ERR`。
- `IO_003`：读路径故障注入应返回 `UAC_STATUS_IO_ERR`（不能误报 MISS）。
- `IO_004`：持久化条目损坏应返回 `UAC_STATUS_CORRUPT`，且不得崩溃。
- `IO_005`：可检测到磁盘空间不足时应映射为 `UAC_STATUS_NO_SPACE`。

## 6. 可观测性 / 诊断

- `DIAG_001`：`uac_status_string` 对每个状态码都应返回稳定且非空的文本。
- `DIAG_002`：契约测试不得依赖内部文件命名或目录布局细节。
