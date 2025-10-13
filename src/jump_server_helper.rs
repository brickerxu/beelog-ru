use crate::config::ServerInfo;
use crate::russh_bridge::*;
use anyhow::Error;
use indicatif::{ProgressBar, ProgressStyle};
use std::collections::HashMap;
use std::process::exit;
use std::sync::Arc;
use tokio::sync::Mutex;

const JUMP_SERVER_MARK : &str = "Opt>";

pub struct Helper {
    jump_server_bridges: Vec<JumpServerBridge>,
}

struct JumpServerBridge {
    ssh_bridge: Arc<Mutex<SshBridge>>,
    node: String,
}

impl Helper {
    
    /// 服务器连接
    pub async fn connect(server_info: ServerInfo, nodes: Vec<String>) -> Self {
        let pb = Self::default_progress_bar(nodes.len() as u64, Some("服务器连接".to_string()));
        let pb = Arc::new(pb);
        let mut handles = Vec::new();
        for node in nodes {
            let server_info_clone = server_info.clone();
            let handle = Self::handle_connect(server_info_clone, node, pb.clone());
            handles.push(handle);
        }
        let results = futures::future::join_all(handles).await;
        let mut jump_server_bridges = Vec::new();
        let mut errors = HashMap::new();
        for (node, result) in results {
            match result {
                Ok(ssh_bridge) => {
                    let jump_server = JumpServerBridge {
                        ssh_bridge: Arc::new(Mutex::new(ssh_bridge)),
                        node,
                    };
                    jump_server_bridges.push(jump_server);
                },
                Err(e) => {
                    errors.insert(node, e);
                }
            }
        }
        pb.finish_with_message("连接完成!");
        let mut helper = Self {
            jump_server_bridges,
        };
        if !errors.is_empty() {
            for (node, error) in errors {
                println!("{} > 连接失败: {}", node, error);
            }
            // 断开已连接的资源
            helper.close().await;
            exit(1);
        }
        helper
    }

    /// 命令执行
    pub async fn exec(&mut self, command: &str) {
        let mut tasks = Vec::new();
        for jsb in &self.jump_server_bridges {
            let node = jsb.node.clone();
            let task = Self::handle_exec(&jsb.ssh_bridge, node, command);
            tasks.push(task);
        }

        let results = futures::future::join_all(tasks).await;

        for (node, result) in results {
            match result {
                Ok(output) => {
                    println!("======{}=======", node);
                    println!("{}", output);
                }
                Err(e) => {
                    println!("执行命令错误: {}", e);
                }
            }
        }
    }

    /// 连接关闭
    pub async fn close(&mut self) {
        let pb = Self::default_progress_bar(self.jump_server_bridges.len() as u64, Some("关闭连接".to_string()));
        let pb = Arc::new(pb);
        let mut handles = Vec::new();
        for jsb in &self.jump_server_bridges {
            let pb = pb.clone();
            let node = jsb.node.clone();
            let handle = Self::handle_close(&jsb.ssh_bridge, node, pb);
            handles.push(handle);
        }
        let results = futures::future::join_all(handles).await;

        for (node, result) in results {
            match result {
                Ok(_) => {

                },
                Err(_) => {
                    println!("{} > 关闭失败 ", node);
                }
            }
        }

        pb.finish_with_message("全部关闭!");
    }
    
    /// 默认进度条
    fn default_progress_bar(len: u64, prefix: Option<String>) -> ProgressBar {
        let pb = ProgressBar::new(len);
        pb.set_style(ProgressStyle::default_bar()
            .template("{prefix} {bar:40.cyan/blue} {pos:>5}/{len:5} {msg}").unwrap()
            .progress_chars("=> "));
        if let Some(prefix) = prefix {
            pb.set_prefix(prefix);
        }
        pb
    }

    async fn handle_connect(
        server_info: ServerInfo,
        node: String,
        progress_bar: Arc<ProgressBar>
    ) -> (String, Result<SshBridge, Error>) {
        match SshBridge::create_bridge(server_info, JUMP_SERVER_MARK).await {
            Ok(mut ssh_bridge) => {
                if let Err(e) = ssh_bridge.exec(&node, vec![node.clone()]).await {
                    progress_bar.inc(1);
                    return (node, Err(e));
                }
                progress_bar.inc(1);
                (node, Ok(ssh_bridge))
            }
            Err(e) => (node, Err(e)),
        }
    }

    async fn handle_exec(
        ssh_bridge: &Arc<Mutex<SshBridge>>,
        node: String,
        command: &str
    ) -> (String, Result<String, Error>) {
        let ssh_bridge_arc = Arc::clone(ssh_bridge);
        let mut bridge = ssh_bridge_arc.lock().await;
        match bridge.exec(command, vec![node.clone()]).await {
            Ok(output) => {
                (node, Ok(output))
            },
            Err(e) => {
                (node, Err(e))
            }
        }
    }

    async fn handle_close(
        ssh_bridge: &Arc<Mutex<SshBridge>>,
        node: String,
        progress_bar: Arc<ProgressBar>
    ) -> (String, Result<(), Error>) {
        let ssh_bridge_arc = Arc::clone(ssh_bridge);
        let mut bridge = ssh_bridge_arc.lock().await;
        match bridge.close().await {
            Ok(()) => {
                progress_bar.inc(1);
                (node, Ok(()))
            },
            Err(e) => {
                progress_bar.inc(1);
                (node, Err(e))
            }
        }
    }
}