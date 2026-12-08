/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{backup::BackupParams, console::store_console, sandbox::SandboxPaths};
use crate::{
    BuildServer, Caches, Core, Data, IPC_CHANNEL_BUFFER, Inner, Ipc,
    config::{
        network::AsnGeoLookupConfig,
        server::{Listeners, listener::recovery_mode_addr},
        storage::Storage,
        telemetry::Telemetry,
    },
    ipc::{BroadcastEvent, PushEvent, QueueEvent, ReportingEvent, TrainTaskController},
    manager::{defaults::BootstrapDefaults, migrate::ConfigMigration},
};
use arc_swap::ArcSwap;
use compact_str::CompactString;
use std::{
    net::{IpAddr, Ipv4Addr},
    path::PathBuf,
    sync::Arc,
};
use store::{
    RegistryStore,
    backup::{RestoreMode, RestoreParams, restore_data_store},
    registry::bootstrap::Bootstrap,
};
use tokio::sync::{Notify, mpsc};
use utils::{UnwrapFailure, failed, runtime};

pub struct BootManager {
    pub bootstrap: Bootstrap,
    pub inner: Arc<Inner>,
    pub servers: Listeners,
    pub ipc_rxs: IpcReceivers,
    /// OpenBSD 沙箱（其它平台上是空操作）
    pub sandbox: SandboxPaths,
}

pub struct IpcReceivers {
    pub push_rx: Option<mpsc::Receiver<PushEvent>>,
    pub queue_rx: Option<mpsc::Receiver<QueueEvent>>,
    pub report_rx: Option<mpsc::Receiver<ReportingEvent>>,
    pub broadcast_rx: Option<mpsc::Receiver<BroadcastEvent>>,
}

const HELP: &str = concat!(
    "Stalwart Server v",
    env!("CARGO_PKG_VERSION"),
    r#"

Usage: stalwart [OPTIONS]

Options:
  -c, --config <PATH>              Start server with the specified configuration file
  -e, --export <PATH>              Export all store data to a specific path
  -i, --import <PATH>              Import store data from a specific path
  -o, --console                    Open the store console
  --sandbox-check                  Verify that the OpenBSD sandbox (unveil/pledge) is enforced
  -r, --restore-backup <PATH>      Restore the data store from a local backup directory, then exit
      --backup-name <NAME>         Backup to restore (default: the newest one in the directory)
      --backup-key-file <PATH>     File holding the base64 key of an encrypted backup
      --force                      Overwrite an existing database when restoring
  -h, --help                       Print help
  -V, --version                    Print version
"#
);

#[derive(PartialEq, Eq)]
enum StoreOp {
    Export(BackupParams),
    Import(PathBuf),
    Console,
    None,
}

impl BootManager {
    pub async fn init() -> Self {
        let mut config_path = std::env::var("CONFIG_PATH").ok();
        let mut import_export = StoreOp::None;
        let mut restore_source: Option<PathBuf> = None;
        let mut restore_backup_name = None;
        let mut restore_key_file: Option<PathBuf> = None;
        let mut restore_mode = RestoreMode::RequireEmpty;

        if config_path.is_none() {
            let mut args = std::env::args().skip(1);

            while let Some(arg) = args.next().and_then(|arg| {
                arg.strip_prefix("--")
                    .or_else(|| arg.strip_prefix('-'))
                    .map(|arg| arg.to_string())
            }) {
                let (key, value) = if let Some((key, value)) = arg.split_once('=') {
                    (key.to_string(), Some(value.trim().to_string()))
                } else if hashify::set!(arg.as_bytes(), "console", "o", "force") {
                    (arg, None)
                } else {
                    (arg, args.next())
                };

                match (key.as_str(), value) {
                    ("help" | "h", _) => {
                        eprintln!("{HELP}");
                        std::process::exit(0);
                    }
                    ("version" | "V", _) => {
                        println!("{}", env!("CARGO_PKG_VERSION"));
                        std::process::exit(0);
                    }
                    ("config" | "c", Some(value)) => {
                        config_path = Some(value);
                    }
                    ("export" | "e", Some(value)) => {
                        import_export = StoreOp::Export(BackupParams::new(value.into()));
                    }
                    ("import" | "i", Some(value)) => {
                        import_export = StoreOp::Import(value.into());
                    }
                    ("console" | "o", None) => {
                        import_export = StoreOp::Console;
                    }
                    ("restore-backup" | "r", Some(value)) => {
                        restore_source = Some(value.into());
                    }
                    ("backup-name", Some(value)) => {
                        restore_backup_name = Some(value);
                    }
                    ("backup-key-file", Some(value)) => {
                        restore_key_file = Some(value.into());
                    }
                    ("force", None) => {
                        restore_mode = RestoreMode::Overwrite;
                    }
                    (_, None) => {
                        failed(&format!("Unrecognized command '{key}', try '--help'."));
                    }
                    (_, Some(_)) => failed(&format!(
                        "Missing value for argument '{key}', try '--help'."
                    )),
                }
            }

            if config_path.is_none() {
                if import_export == StoreOp::None && restore_source.is_none() {
                    eprintln!("{HELP}");
                } else {
                    eprintln!("Missing '--config' argument for import/export/restore.")
                }
                std::process::exit(0);
            }
        }

        // OpenBSD 沙箱第一步：chroot（可选）。必须在读配置文件、打开存储之前，
        // 因为 chroot 之后 `-c` 和配置里的所有路径都按 **jail 内** 的绝对路径解释
        // （宿主的 -c 路径在 jail 里不存在）。store 是在 RegistryStore::init 里打开的，
        // 所以 chroot 不能晚于它，否则会拿宿主路径去开 jail 内的库。
        let mut sandbox = SandboxPaths::from_env();
        if import_export == StoreOp::None && sandbox.is_enabled() {
            if let Err(err) = sandbox.enter_chroot() {
                failed(&format!("OpenBSD sandbox: {err}"));
            }
        }

        // 配置文件所在目录：运行时改配置会写回这里，沙箱要放行。
        // 配置路径本身可以是相对路径（相对启动 cwd），这里统一解析成绝对路径，
        // 否则会被后面「只接受绝对路径」的过滤丢掉。
        let config_dir = config_path.as_deref().and_then(|path| {
            let parent = std::path::Path::new(path).parent()?;
            let parent = if parent.as_os_str().is_empty() {
                std::path::Path::new(".")
            } else {
                parent
            };
            let absolute = if parent.is_absolute() {
                parent.to_path_buf()
            } else {
                std::env::current_dir().ok()?.join(parent)
            };
            Some(absolute.to_string_lossy().into_owned())
        });

        if let (Some(source), Some(config_path)) = (restore_source, config_path.as_ref()) {
            let params = RestoreParams {
                source,
                backup_name: restore_backup_name,
                key: restore_key_file.map(|path| {
                    std::fs::read_to_string(&path).unwrap_or_else(|err| {
                        failed(&format!("Failed to read {}: {err}", path.display()))
                    })
                }),
                mode: restore_mode,
            };
            match restore_data_store(PathBuf::from(config_path), params).await {
                Ok(info) => {
                    println!("Restored backup {} ({} bytes).", info.name, info.size);
                    std::process::exit(0);
                }
                Err(err) => failed(&format!("Restore failed: {err}")),
            }
        }

        // Initialize registry
        let registry = RegistryStore::init(
            PathBuf::from(config_path.unwrap()),
            import_export == StoreOp::None,
        )
        .await
        .failed("⚠️ Startup failed");
        let mut bootstrap = Bootstrap::new(registry).await;
        bootstrap.data_store.clone().report_cluster(&mut bootstrap);

        // Add safe defaults if missing
        if import_export == StoreOp::None {
            bootstrap.insert_safe_defaults().await;
        }

        // OpenBSD 沙箱第二步：按组件登记各自的目录，然后 unveil 并锁定。
        // 必须在绑定端口、放弃 root 权限之前完成；chroot 已在上面做过。
        if import_export == StoreOp::None && sandbox.is_enabled() {
            collect_sandbox_paths(&mut bootstrap, config_dir.as_deref(), &mut sandbox).await;
            if let Err(err) = sandbox.lock_filesystem() {
                failed(&format!("OpenBSD sandbox: {err}"));
            }
            eprintln!("OpenBSD sandbox: {}", sandbox.describe());
        }

        // Start listeners
        let mut servers = Listeners::parse(&mut bootstrap).await;
        servers.bind_and_drop_priv(&mut bootstrap);

        // Parse storage
        let storage = Storage::parse(&mut bootstrap).await;
        if import_export == StoreOp::None
            && !bootstrap.registry.is_bootstrap_mode()
            && !bootstrap.registry.is_recovery_mode()
        {
            ConfigMigration::run(&mut bootstrap, &storage.data, &storage.memory)
                .await
                .failed("Configuration migration failed");
        }
        let (ipc, ipc_rxs) = build_ipc(!storage.coordinator.is_none());

        // Parse telemetry
        let telemetry = Telemetry::parse(&mut bootstrap, &storage, ipc.index_queue_notify()).await;

        match import_export {
            StoreOp::None => {
                // Parse components
                let core = Core::parse(&mut bootstrap, storage).await;
                let data = Data::parse(&mut bootstrap).await;
                let (cache, swap_rx) = Caches::parse(&mut bootstrap, &core.storage).await;

                // Enable telemetry

                // SPDX-SnippetBegin
                // SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
                // SPDX-License-Identifier: LicenseRef-SEL
                #[cfg(feature = "enterprise")]
                telemetry.enable(core.is_enterprise_edition());
                // SPDX-SnippetEnd

                #[cfg(not(feature = "enterprise"))]
                telemetry.enable(false);

                if bootstrap.registry.is_bootstrap_mode() {
                    trc::event!(
                        Server(trc::ServerEvent::BootstrapMode),
                        Hostname = CompactString::from(bootstrap.registry.local_hostname()),
                        Details = format!(
                            "No configuration file was found. Port {} is open for initial setup.",
                            recovery_mode_addr().port()
                        ),
                        Version = env!("CARGO_PKG_VERSION"),
                    );
                } else if bootstrap.registry.is_recovery_mode() {
                    trc::event!(
                        Server(trc::ServerEvent::RecoveryMode),
                        Details = format!(
                            "Port {} is open for troubleshooting and recovery.",
                            recovery_mode_addr().port()
                        ),
                        Hostname = CompactString::from(bootstrap.registry.local_hostname()),
                        Version = env!("CARGO_PKG_VERSION"),
                    );
                } else {
                    trc::event!(
                        Server(trc::ServerEvent::Startup),
                        Hostname = CompactString::from(bootstrap.registry.local_hostname()),
                        Version = env!("CARGO_PKG_VERSION"),
                    );
                }

                if core.storage.coordinator.is_enabled() {
                    trc::event!(
                        Cluster(trc::ClusterEvent::Startup),
                        NodeId = bootstrap.registry.node_id(),
                        Type = CompactString::from(
                            bootstrap.registry.cluster_role().unwrap_or("[default]")
                        ),
                        Details = bootstrap.registry.cluster_push_shard()
                    );
                }

                // Build shared inner
                let has_remote_asn = matches!(
                    core.network.asn_geo_lookup,
                    AsnGeoLookupConfig::Resource { .. }
                );
                let inner = Arc::new(Inner {
                    shared_core: ArcSwap::new(Arc::from(core)),
                    data,
                    ipc,
                    cache,
                });

                if !bootstrap.registry.is_recovery_mode() {
                    // Start the cache swap tier writer
                    crate::cache::swap::SwapTier::start(&inner, swap_rx);

                    // Load spam model
                    if let Err(err) = inner.build_server().spam_model_reload().await {
                        trc::error!(
                            err.details("Failed to load spam filter model")
                                .caused_by(trc::location!())
                        );
                    }

                    // Fetch ASN database
                    if has_remote_asn {
                        inner
                            .build_server()
                            .lookup_asn_country(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)))
                            .await;
                    }
                }

                // Parse TCP acceptors
                servers
                    .parse_tcp_acceptors(&mut bootstrap, inner.clone())
                    .await;

                // OpenBSD 沙箱第二步：端口已绑定、权限已放弃，上 pledge
                if let Err(err) = sandbox.apply_pledge() {
                    failed(&format!("OpenBSD sandbox: {err}"));
                }

                BootManager {
                    inner,
                    bootstrap,
                    servers,
                    ipc_rxs,
                    sandbox,
                }
            }
            StoreOp::Export(path) => {
                // Enable telemetry
                telemetry.enable(false);

                // Parse settings and backup
                Core::parse(&mut bootstrap, storage)
                    .await
                    .backup(path)
                    .await;
                drop(bootstrap);
                runtime::exit(0);
            }
            StoreOp::Import(path) => {
                // Enable telemetry
                telemetry.enable(false);

                // Parse settings and restore
                Core::parse(&mut bootstrap, storage)
                    .await
                    .restore(path)
                    .await;
                drop(bootstrap);
                runtime::exit(0);
            }
            StoreOp::Console => {
                // Store console
                store_console(Core::parse(&mut bootstrap, storage).await.storage.data).await;
                drop(bootstrap);
                runtime::exit(0);
            }
        }
    }
}

/// 按组件收集 OpenBSD 沙箱需要的路径。
///
/// 只登记“运行时会写入”的位置：各存储后端、cache swap、tracer 日志、ACME 工作目录、
/// 配置文件所在目录，外加 /tmp。其余位置在沙箱里一律只读（unveil "/" r），
/// 因为配置里的路径可以是任意位置，逐个枚举并不现实。
async fn collect_sandbox_paths(
    bp: &mut Bootstrap,
    config_dir: Option<&str>,
    sandbox: &mut SandboxPaths,
) {
    use registry::schema::structs as cfg;

    // 注意：不要读 cfg::Bootstrap —— 它是 OBJ_NOT_STORED（只在 API 层出现、不落库），
    // 运行时读出来永远是默认值，等于什么都没收集到。要按组件一个个读：
    // DataStore 走 RegistryStore::get 对 ObjectType::DataStore 的特殊分支（读配置文件），
    // BlobStore / SearchStore 是 OBJ_SINGLETON 落库对象，Tracer 是列表对象。

    // ---- 数据/搜索/blob/cache-swap/metrics/tracing：所有能落地的 store ----
    match bp.setting_infallible::<cfg::DataStore>().await {
        cfg::DataStore::RocksDb(store) => sandbox.allow_write(&store.path),
        cfg::DataStore::Sqlite(store) => sandbox.allow_write(&store.path),
        cfg::DataStore::FoundationDb(store) => fdb_cluster_file(&store, sandbox),
        cfg::DataStore::PostgreSql(store) => postgres_paths(&store, sandbox),
        _ => {}
    }
    match bp.setting_infallible::<cfg::SearchStore>().await {
        cfg::SearchStore::FoundationDb(store) => fdb_cluster_file(&store, sandbox),
        cfg::SearchStore::PostgreSql(store) => postgres_paths(&store, sandbox),
        _ => {}
    }
    // Redis 在每个位置都是独立的连接配置，必须逐位置枚举
    // （`InMemoryStore` 只是其中一处）。
    match bp.setting_infallible::<cfg::InMemoryStore>().await {
        cfg::InMemoryStore::Redis(store) => redis_paths(&store, sandbox),
        cfg::InMemoryStore::RedisCluster(store) => redis_cluster_paths(&store, sandbox),
        cfg::InMemoryStore::RedisSentinel(store) => redis_sentinel_paths(&store, sandbox),
        #[cfg(feature = "enterprise")]
        cfg::InMemoryStore::Sharded(sharded) => in_memory_shard_paths(&sharded, sandbox),
        cfg::InMemoryStore::Keep(keep) => keep_tls_paths(&keep, sandbox),
        _ => {}
    }

    blob_store_paths(&bp.setting_infallible::<cfg::BlobStore>().await, sandbox);
    // cache 的本地溢出目录；BlobStore 型 swap 只在 FoundationDB/S3/Azure 时可能有
    // 本地文件要读（v1.1.0 的 BlobSwapStore 没有 FileSystem 变体，本地文件只能
    // 通过 CacheSwap::LocalFile）。
    match &bp.setting_infallible::<cfg::Cache>().await.swap {
        cfg::CacheSwap::LocalFile(swap) => sandbox.allow_write(&swap.path),
        cfg::CacheSwap::BlobStore(swap) => match &swap.store {
            cfg::BlobSwapStore::FoundationDb(store) => fdb_cluster_file(store, sandbox),
            cfg::BlobSwapStore::S3(store) => s3_credentials_file(store, sandbox),
            cfg::BlobSwapStore::Azure(store) => azure_token_file(&store.auth, sandbox),
            cfg::BlobSwapStore::PostgreSql(store) => postgres_paths(store, sandbox),
            _ => {}
        },
        cfg::CacheSwap::InMemory(swap) => match &swap.store {
            cfg::InMemorySwapStore::Redis(store) => redis_paths(store, sandbox),
            cfg::InMemorySwapStore::RedisCluster(store) => redis_cluster_paths(store, sandbox),
            cfg::InMemorySwapStore::RedisSentinel(store) => redis_sentinel_paths(store, sandbox),
            cfg::InMemorySwapStore::Keep(keep) => keep_tls_paths(keep, sandbox),
            _ => {}
        },
        cfg::CacheSwap::Disabled => {}
    }
    // 企业版还有独立的 metrics / tracing store（也能选 FoundationDB / PostgreSQL）
    #[cfg(feature = "enterprise")]
    {
        match bp.setting_infallible::<cfg::MetricsStore>().await {
            cfg::MetricsStore::FoundationDb(store) => fdb_cluster_file(&store, sandbox),
            cfg::MetricsStore::PostgreSql(store) => postgres_paths(&store, sandbox),
            _ => {}
        }
        match bp.setting_infallible::<cfg::TracingStore>().await {
            cfg::TracingStore::FoundationDb(store) => fdb_cluster_file(&store, sandbox),
            cfg::TracingStore::PostgreSql(store) => postgres_paths(&store, sandbox),
            _ => {}
        }
    }

    // ---- 日志 ----
    for tracer in bp.list_infallible::<cfg::Tracer>().await {
        if let cfg::Tracer::Log(tracer) = &tracer.object {
            sandbox.allow_write(&tracer.path);
        }
    }

    // ---- 备份目标 ----
    // `backupTarget` 选 FileSystem 时备份会写到本地目录，必须可写；选 S3 时
    // 走的是凭据文件（由 blob store 的 s3_credentials_file 覆盖）。
    if let cfg::BackupTarget::FileSystem(target) = bp
        .setting_infallible::<cfg::DataRetention>()
        .await
        .backup_target
    {
        sandbox.allow_write(&target.path);
    }

    // ---- 目录（认证）后端 ----
    // LDAP 的 `ldapi://` 走 unix socket，OIDC / SQL 的 secret 可能是
    // `@type: File`（由下面的通用扫描覆盖）；SQL 目录库若是独立 SQLite，
    // 目录要可写。
    for directory in bp.list_infallible::<cfg::Directory>().await {
        match &directory.object {
            cfg::Directory::Sql(sql) => sql_auth_store_paths(&sql.store, sandbox),
            cfg::Directory::Ldap(ldap) => {
                ldap_socket_path(&ldap.url, sandbox);
                #[cfg(feature = "enterprise")]
                for url in ldap.url_failover.iter() {
                    ldap_socket_path(url, sandbox);
                }
            }
            _ => {}
        }
    }

    // ---- lookup 后端 ----
    for lookup in bp.list_infallible::<cfg::StoreLookup>().await {
        lookup_store_paths(&lookup.object.store, sandbox);
    }

    // ---- 集群协调器 ----
    match bp.setting_infallible::<cfg::Coordinator>().await {
        cfg::Coordinator::Redis(store) => redis_paths(&store, sandbox),
        cfg::Coordinator::RedisCluster(store) => redis_cluster_paths(&store, sandbox),
        cfg::Coordinator::RedisSentinel(store) => redis_sentinel_paths(&store, sandbox),
        cfg::Coordinator::Keep(keep) => keep_tls_paths(&keep, sandbox),
        _ => {}
    }

    // ---- WebUI ----
    // 包会解压到 unpackDirectory（未配置时落在临时目录）；resource_url 支持
    // `file://` 前缀（dev_mode 用的就是本地 zip），那种情况下这个文件也要能读到。
    for app in bp.list_infallible::<cfg::Application>().await {
        if let Some(dir) = &app.object.unpack_directory {
            sandbox.allow_write(dir);
        }
        if let Some(file) = app.object.resource_url.strip_prefix("file://") {
            sandbox.allow_read(file);
        }
    }

    // 注意：AcmeProvider.directory 是 ACME 服务端的 **URL**
    // （如 https://acme-v02.api.letsencrypt.org/directory），不是本地目录。
    // ACME 的账户/证书都存进 data/blob store，所以这里不该登记任何路径。

    // ---- 密钥/证书里写成 `@type: File` 的那些 ----
    // 默认策略下读本来就不受限，这些登记只是给 STALWART_UNVEIL_STRICT=on 用的；
    // 严格模式下漏登记会让对应功能在运行时读不到文件。通用扫描覆盖所有落库的
    // 配置对象（含租户级的 Directory / DkimSignature / DnsServer，也含上游以后
    // 新增的 File 型字段）。
    if sandbox.is_strict() {
        collect_secret_file_paths(bp, sandbox).await;
    }

    if let Some(dir) = config_dir {
        sandbox.allow_write(dir);
    }

    // 临时文件（std::env::temp_dir()，尊重 TMPDIR）与 unix socket
    sandbox.allow_write(std::env::temp_dir().to_string_lossy());

    // CA 信任锚。默认模式读本来不受限，这里是为了严格模式与 chroot：
    //   * 标准位置（OpenBSD 是 /etc/ssl/cert.pem + /etc/ssl/certs，
    //     其它 Unix 见 openssl-probe 的清单）：登记 /etc/ssl 已覆盖；
    //   * 部署方把 CA 放在别处时会设 SSL_CERT_FILE / SSL_CERT_DIR，
    //     openssl-probe（rustls-native-certs 用它）只认存在的文件，
    //     这里跟着登记，免得严格模式下被拦。
    sandbox.allow_read("/etc/ssl");
    for var in ["SSL_CERT_FILE", "SSL_CERT_DIR"] {
        if let Ok(path) = std::env::var(var)
            && !path.trim().is_empty()
        {
            sandbox.allow_read(path.trim());
        }
    }

    // 一个写路径都没收集到说明配置没读出来，运行时会到处 EACCES，直接说清楚
    if sandbox.write_paths().is_empty() {
        eprintln!(
            "OpenBSD sandbox: warning: no writable path was collected from the configuration, \
             runtime writes will likely fail. Set STALWART_UNVEIL_EXTRA=\"/your/data:rwc\" \
             or STALWART_SANDBOX=off."
        );
    }
}

/// Azure 的 WorkloadIdentity 认证从本地文件读令牌（token_file），
/// 其它认证方式（SharedKey / SasToken / ClientSecret / ManagedIdentity）不需要文件。
fn azure_token_file(auth: &registry::schema::structs::AzureAuth, sandbox: &mut SandboxPaths) {
    use registry::schema::structs as cfg;
    if let cfg::AzureAuth::WorkloadIdentity(identity) = auth
        && let Some(file) = &identity.token_file
    {
        sandbox.allow_read(file);
    }
}

/// Keep 协调器/内存库客户端用的本地 TLS 文件（集群 mTLS）。这些是只读路径，
/// 但严格模式与 chroot 下必须能读到，否则连不上集群。
fn keep_tls_paths(keep: &registry::schema::structs::KeepStore, sandbox: &mut SandboxPaths) {
    use registry::schema::structs as cfg;
    match &keep.tls {
        cfg::KeepTls::Authority(auth) => {
            sandbox.allow_read(&auth.ca_path);
            sandbox.allow_read(&auth.cert_path);
            sandbox.allow_read(&auth.key_path);
        }
        cfg::KeepTls::RawPublicKeys(keys) => {
            sandbox.allow_read(&keys.key_path);
            sandbox.allow_read(&keys.server_keys_path);
        }
        cfg::KeepTls::Disabled => {}
    }
}

/// Blob store 里可能出现的本地路径。
///
/// 文件系统后端（含企业版分片里每个 FileSystem 分片）是**可写**目录；
/// FoundationDB 要读 cluster 描述文件，Azure 的 WorkloadIdentity 要读
/// 本地令牌文件，S3 的 profile 指向共享凭据文件——这三个是**只读**。
///
/// 只登记顶层变体会把分片目录整个漏掉，写 blob 时直接 EACCES，所以分片要递归。
fn blob_store_paths(store: &registry::schema::structs::BlobStore, sandbox: &mut SandboxPaths) {
    use registry::schema::structs as cfg;
    match store {
        cfg::BlobStore::FileSystem(store) => sandbox.allow_write(&store.path),
        cfg::BlobStore::FoundationDb(store) => fdb_cluster_file(store, sandbox),
        cfg::BlobStore::Azure(store) => azure_token_file(&store.auth, sandbox),
        cfg::BlobStore::S3(store) => s3_credentials_file(store, sandbox),
        #[cfg(feature = "enterprise")]
        cfg::BlobStore::Sharded(sharded) => {
            for base in sharded.stores.iter() {
                match base {
                    cfg::BlobStoreBase::FileSystem(store) => sandbox.allow_write(&store.path),
                    cfg::BlobStoreBase::FoundationDb(store) => fdb_cluster_file(store, sandbox),
                    cfg::BlobStoreBase::Azure(store) => azure_token_file(&store.auth, sandbox),
                    cfg::BlobStoreBase::S3(store) => s3_credentials_file(store, sandbox),
                    _ => {}
                }
            }
        }
        _ => {}
    }
}

/// SQL 的 host 可以写成一个**目录**，表示走 unix domain socket
/// （PostgreSQL 的 `/var/run/postgresql`）。连 socket 在内核里是 UNVEIL_WRITE，
/// 所以那个目录要登记成可写。MySQL 不走这条：代码里固定 `.prefer_socket(false)`。
fn unix_socket_path(host: &str, sandbox: &mut SandboxPaths) {
    let host = host.trim();
    if host.starts_with('/') {
        sandbox.allow_write(host);
    }
}

/// PostgreSQL 的每个连接配置（主库 + 读副本）都可能有 unix socket host。
fn postgres_paths(store: &registry::schema::structs::PostgreSqlStore, sandbox: &mut SandboxPaths) {
    unix_socket_path(&store.host, sandbox);
    #[cfg(feature = "enterprise")]
    for replica in store.read_replicas.iter() {
        unix_socket_path(&replica.host, sandbox);
    }
}

/// Redis 用 `redis+unix:///path/to.sock` 或 `unix:///path/to.sock` 走 unix socket。
fn unix_socket_url(url: &str, sandbox: &mut SandboxPaths) {
    let Some(rest) = url
        .strip_prefix("redis+unix://")
        .or_else(|| url.strip_prefix("valkey+unix://"))
        .or_else(|| url.strip_prefix("unix://"))
    else {
        return;
    };
    // 去掉 query（?db=1&pass=...）再登记
    let path = rest.split('?').next().unwrap_or(rest);
    if path.starts_with('/') {
        sandbox.allow_write(path);
    }
}

fn redis_paths(store: &registry::schema::structs::RedisStore, sandbox: &mut SandboxPaths) {
    unix_socket_url(&store.url, sandbox);
}

fn redis_cluster_paths(
    store: &registry::schema::structs::RedisClusterStore,
    sandbox: &mut SandboxPaths,
) {
    for url in store.urls.iter() {
        unix_socket_url(url, sandbox);
    }
    secret_optional_path(&store.auth_secret, sandbox);
}

fn redis_sentinel_paths(
    store: &registry::schema::structs::RedisSentinelStore,
    sandbox: &mut SandboxPaths,
) {
    for url in store.urls.iter() {
        unix_socket_url(url, sandbox);
    }
    secret_optional_path(&store.auth_secret, sandbox);
    secret_optional_path(&store.sentinel_secret, sandbox);
}

/// `SecretKeyOptional::File` 里的路径。通用扫描覆盖的是落库对象，
/// 而这些密钥挂在深层嵌套的 store 结构里，显式补一次更稳。
fn secret_optional_path(
    secret: &registry::schema::structs::SecretKeyOptional,
    sandbox: &mut SandboxPaths,
) {
    if let registry::schema::structs::SecretKeyOptional::File(file) = secret {
        sandbox.allow_read(&file.file_path);
    }
}

/// LDAP 的 `ldapi://%2fvar%2frun%2fldapi` 走 unix socket（路径是 percent-encoded
/// 的 host 部分）。connect(2) 到 unix socket 在内核里要求 UNVEIL_WRITE。
fn ldap_socket_path(url: &str, sandbox: &mut SandboxPaths) {
    let Some(rest) = url.strip_prefix("ldapi://") else {
        return;
    };
    let host = rest.split('/').next().unwrap_or(rest);
    let path = percent_decode(host);
    if path.starts_with('/') {
        sandbox.allow_write(&path);
    }
}

/// percent-decode（`%2f` → `/`）。只处理 path 里会出现的转义，够用即可。
fn percent_decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push(hi << 4 | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// `SqlAuthStore` 里的本地路径（独立 SQLite 目录要可写；PG 可能是 unix socket）。
fn sql_auth_store_paths(
    store: &registry::schema::structs::SqlAuthStore,
    sandbox: &mut SandboxPaths,
) {
    use registry::schema::structs as cfg;
    match store {
        cfg::SqlAuthStore::Sqlite(store) => sandbox.allow_write(&store.path),
        cfg::SqlAuthStore::PostgreSql(store) => postgres_paths(store, sandbox),
        _ => {}
    }
}

/// `LookupStore` 里的本地路径。每个变体都要过一遍：漏一个就有一条
/// 「换个 lookup 后端就在严格模式/chroot 下起不来」的路径。
fn lookup_store_paths(store: &registry::schema::structs::LookupStore, sandbox: &mut SandboxPaths) {
    use registry::schema::structs as cfg;
    match store {
        cfg::LookupStore::Sqlite(store) => sandbox.allow_write(&store.path),
        cfg::LookupStore::PostgreSql(store) => postgres_paths(store, sandbox),
        cfg::LookupStore::Redis(store) => redis_paths(store, sandbox),
        cfg::LookupStore::RedisCluster(store) => redis_cluster_paths(store, sandbox),
        cfg::LookupStore::RedisSentinel(store) => redis_sentinel_paths(store, sandbox),
        cfg::LookupStore::Keep(keep) => keep_tls_paths(keep, sandbox),
        #[cfg(feature = "enterprise")]
        cfg::LookupStore::Sharded(sharded) => in_memory_shard_paths(sharded, sandbox),
        _ => {}
    }
}

/// 企业版分片内存库：每个分片是一条独立的 Redis 连接配置。
#[cfg(feature = "enterprise")]
fn in_memory_shard_paths(
    sharded: &registry::schema::structs::ShardedInMemoryStore,
    sandbox: &mut SandboxPaths,
) {
    use registry::schema::structs as cfg;
    for base in sharded.stores.iter() {
        match base {
            cfg::InMemoryStoreBase::Redis(store) => redis_paths(store, sandbox),
            cfg::InMemoryStoreBase::RedisCluster(store) => redis_cluster_paths(store, sandbox),
            cfg::InMemoryStoreBase::RedisSentinel(store) => redis_sentinel_paths(store, sandbox),
        }
    }
}

/// FoundationDB 的集群描述文件是本地文件（只读）：只有 `cluster` 选
/// `@type: File` 时才有路径，`Manual` 变体是直接写死的 coordinator 列表。
fn fdb_cluster_file(
    store: &registry::schema::structs::FoundationDbStore,
    sandbox: &mut SandboxPaths,
) {
    if let registry::schema::structs::FoundationDbCluster::File(file) = &store.cluster
        && let Some(path) = &file.path
    {
        sandbox.allow_read(path);
    }
}

/// S3 只用 `profile` 时会去读共享凭据文件：`AWS_SHARED_CREDENTIALS_FILE`
/// 或 `$HOME/.aws/credentials`。严格模式与 chroot 下要能读到，否则 S3 起不来。
fn s3_credentials_file(store: &registry::schema::structs::S3Store, sandbox: &mut SandboxPaths) {
    if store.profile.is_none() {
        return;
    }
    if let Some(path) = std::env::var_os("AWS_SHARED_CREDENTIALS_FILE") {
        sandbox.allow_read(path.to_string_lossy());
    } else if let Some(home) = std::env::var_os("HOME") {
        sandbox.allow_read(
            std::path::Path::new(&home)
                .join(".aws/credentials")
                .to_string_lossy(),
        );
    }
}

/// 通用扫描：把配置里所有「值可以写成 `@type: File`」的密钥字段登记成只读。
///
/// 这类字段散落在六个枚举（`SecretKey` / `SecretKeyOptional` / `SecretText` /
/// `SecretTextOptional` / `PublicText` / `PublicStringOptional`）和 26 个对象类型里
/// ——DKIM 私钥、TLS 证书与私钥、OIDC 签名/加密密钥、DNS TSIG 密钥、LDAP bind
/// secret、WebHook 签名密钥、各家 DNS/对象存储的 API key、Redis/NATS 口令、
/// `SymmetricKey` 等等。逐字段手写过一版，只覆盖到 7 个对象类型，剩下的都是
/// 严格模式下会 ENOENT 的洞。
///
/// 所以这里不枚举字段，而是把每个配置对象序列化成 JSON 再递归找
/// `{"@type": "File", "filePath": "..."}`：上游以后新增 File 型字段也自动覆盖，
/// 不用回来改这段。
///
/// 两类对象跳过：
/// * `OBJ_NOT_STORED`（`Bootstrap`、`ApiKey`、`AppPassword` 等）不落库，读出来都是默认值。
///   `DataStore` 例外：它虽然也标了 `OBJ_NOT_STORED`，但 `RegistryStore::get` 对它走
///   「读配置文件」的特殊分支，能拿到真实配置（Postgres/MySQL 的口令也可能写在文件里）。
/// * `OBJ_FILTER_ACCOUNT`（归档邮件、掩码邮箱、用户公钥等）是随账户增长的用户数据，
///   不存在 File 型密钥，全表扫一遍纯属浪费。
async fn collect_secret_file_paths(bp: &mut Bootstrap, sandbox: &mut SandboxPaths) {
    use registry::schema::prelude::{
        OBJ_FILTER_ACCOUNT, OBJ_NOT_STORED, OBJ_SINGLETON, ObjectType,
    };
    use registry::types::{EnumImpl, id::ObjectId};
    use store::registry::RegistryQuery;
    use types::id::Id;

    for id in 0..ObjectType::COUNT as u16 {
        let Some(object_type) = ObjectType::from_id(id) else {
            continue;
        };
        let flags = object_type.flags();
        if flags & OBJ_FILTER_ACCOUNT != 0
            || (flags & OBJ_NOT_STORED != 0 && object_type != ObjectType::DataStore)
        {
            continue;
        }

        let object_ids = if flags & OBJ_SINGLETON != 0 {
            // 单例对象不写 IndexId 键（见 RegistryWrite::write 里的 write_id），
            // 走 query 只会拿到空列表，得直接按 Id::singleton() 取。
            vec![Id::singleton()]
        } else {
            match bp
                .registry
                .query::<Vec<Id>>(RegistryQuery::new(object_type))
                .await
            {
                Ok(ids) => ids,
                Err(err) => {
                    eprintln!(
                        "OpenBSD sandbox: warning: cannot list {} objects ({err}), \
                         File-type secrets of this type will not be readable in strict mode.",
                        object_type.as_str()
                    );
                    continue;
                }
            }
        };

        for object_id in object_ids {
            let object = match bp.registry.get(ObjectId::new(object_type, object_id)).await {
                Ok(Some(object)) => object,
                Ok(None) => continue,
                Err(err) => {
                    eprintln!(
                        "OpenBSD sandbox: warning: cannot read {} object {object_id} ({err}), \
                         its File-type secrets will not be readable in strict mode.",
                        object_type.as_str()
                    );
                    continue;
                }
            };
            let Ok(value) = serde_json::to_value(&object.inner) else {
                continue;
            };
            // 借用一下把路径收集出来，避免在递归里同时持有 &mut sandbox
            let mut paths = Vec::new();
            collect_file_paths(&value, &mut paths);
            for path in paths {
                sandbox.allow_read(&path);
            }
        }
    }
}

/// 递归找出所有 `{"@type": "File", "filePath": ...}` 里的路径。
///
/// 六个密钥枚举都是 `#[serde(tag = "@type")]`、`File` 变体装 `SecretKeyFile`
/// （字段名 `filePath`），所以只需要认这一种形状。
fn collect_file_paths(value: &serde_json::Value, out: &mut Vec<String>) {
    match value {
        serde_json::Value::Object(map) => {
            if map.get("@type").and_then(|tag| tag.as_str()) == Some("File")
                && let Some(path) = map.get("filePath").and_then(|path| path.as_str())
            {
                out.push(path.to_string());
            }
            for (_, child) in map {
                collect_file_paths(child, out);
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                collect_file_paths(item, out);
            }
        }
        _ => {}
    }
}

pub fn build_ipc(has_pubsub: bool) -> (Ipc, IpcReceivers) {
    // Build ipc receivers
    let (push_tx, push_rx) = mpsc::channel(IPC_CHANNEL_BUFFER);
    let (queue_tx, queue_rx) = mpsc::channel(IPC_CHANNEL_BUFFER);
    let (report_tx, report_rx) = mpsc::channel(IPC_CHANNEL_BUFFER);
    let (broadcast_tx, broadcast_rx) = mpsc::channel(IPC_CHANNEL_BUFFER);
    (
        Ipc {
            push_tx,
            push_subscribers: Default::default(),
            queue_tx,
            report_tx,
            broadcast_tx: has_pubsub.then_some(broadcast_tx),
            task_tx: Default::default(),
            index_tx: Arc::new(Notify::new()),
            train_task_controller: Arc::new(TrainTaskController::default()),
        },
        IpcReceivers {
            push_rx: Some(push_rx),
            queue_rx: Some(queue_rx),
            report_rx: Some(report_rx),
            broadcast_rx: has_pubsub.then_some(broadcast_rx),
        },
    )
}
