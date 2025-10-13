use crate::config::ServerInfo;
use crate::mfa;
use anyhow::{anyhow, Error, Result};
use russh::client::{AuthResult, Config, Handle, Handler, KeyboardInteractiveAuthResponse, Msg};
use russh::keys::{decode_secret_key, ssh_key, PrivateKeyWithHashAlg};
use russh::{Channel, ChannelMsg, Disconnect, MethodKind};
use std::sync::Arc;
use tokio::time::{timeout, Duration, Instant};

const MFA_MARK : &str = "OTP Code";

struct ClientHandler {

}

impl Handler for ClientHandler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        _server_public_key: &ssh_key::PublicKey,
    ) -> Result<bool, Self::Error> {
        Ok(true)
    }

}



pub struct SshBridge {
    handle: Handle<ClientHandler>,
    channel: Channel<Msg>
}

impl SshBridge {
    pub async fn create_bridge(server_info: ServerInfo, prompts: &str) -> Result<Self, Error> {
        let mut config = Config::default();
        config.inactivity_timeout = Some(std::time::Duration::from_secs(30));
        config.keepalive_interval = Some(std::time::Duration::from_secs(5)); // 每 5 秒发一次 keepalive
        let config = Arc::new(config);
        let mut handle = russh::client::connect(config.clone(), format!("{}:{}", server_info.host, server_info.port), ClientHandler {}).await?;

        // 公钥认证
        let key = decode_secret_key(std::fs::read_to_string(server_info.key_path).unwrap().as_str(), None)?;
        let user = server_info.user.clone();
        let auth_res = handle.authenticate_publickey(user,
                                                     PrivateKeyWithHashAlg::new(
                                                         Arc::new(key),
                                                         handle.best_supported_rsa_hash().await?.flatten(),
                                                     ),
        ).await?;

        match auth_res {
            AuthResult::Success => {},
            AuthResult::Failure {
                partial_success: _,
                remaining_methods,
            } => {
                if remaining_methods.contains(&MethodKind::KeyboardInteractive) {
                    let response = handle.authenticate_keyboard_interactive_start(server_info.user.clone(), None).await?;
                    match response {
                        KeyboardInteractiveAuthResponse::Success => {},
                        KeyboardInteractiveAuthResponse::Failure {
                            remaining_methods: _,
                            partial_success: _
                        } => {
                            return Err(anyhow!("启用交互认证失败"));
                        },
                        KeyboardInteractiveAuthResponse::InfoRequest {
                            name: _,
                            instructions: _,
                            prompts
                        } => {
                            for prompt in prompts {
                                if prompt.prompt.contains(MFA_MARK) {
                                    match server_info.secret_code.clone() {
                                        None => {
                                            return Err(anyhow!("未配置MFA码！"));
                                        }
                                        Some(secret_code) => {
                                            let mfa_code = mfa::get_google_code(secret_code.as_str());
                                            handle.authenticate_keyboard_interactive_respond(vec!(mfa_code)).await?;
                                        }
                                    }
                                } else {
                                    return Err(anyhow!("未知的验证方式: {}", prompt.prompt));
                                }
                            }
                        }
                    }
                } else {
                    return Err(anyhow!("未知的验证方式: {:?}", remaining_methods));
                }
            }
        }

        let mut channel = handle.channel_open_session().await?;
        // 申请一个 PTY（伪终端）
        channel.request_pty(true, "xterm", 80, 24, 0, 0, &[])
            .await?;
        channel.request_shell(true).await?;
        // tokio::time::sleep(Duration::from_secs(40)).await; // wait 40s
        // channel.data("echo hello\r".as_bytes()).await?;

        let (matched_prompt, _) = Self::wait_for_prompt(&mut channel, vec!(prompts.to_string()), 10).await?;
        if !matched_prompt.is_empty() {
            if matched_prompt != prompts {
                return Err(anyhow!("未能正确连接"));
            }
        } else {
            return Err(anyhow!("未能正确连接"));
        }
        Ok(SshBridge {
            handle,
            channel
        })
    }

    /// 命令执行
    pub async fn exec(&mut self, command: &str, prompts: Vec<String>) -> Result<String, Error> {
        // println!("command: {}", command);
        self.channel.data(format!("{}\r", command).as_bytes()).await?;
        let (_, output) = Self::wait_for_prompt(&mut self.channel, prompts, 60 * 30).await?;
        Ok(output)
    }

    /// 关闭连接
    pub async fn close(&mut self) -> Result<(), Error> {
        let channel = &mut self.channel;
        channel.eof().await;
        channel.close().await;
        self.handle
            .disconnect(Disconnect::ByApplication, "", "English")
            .await?;
        Ok(())
    }

    async fn wait_for_prompt(
        channel: &mut Channel<Msg>,
        prompts: Vec<String>,
        max_total_wait_secs: u64, // 总体超时时间，防止死锁
    ) -> Result<(String, String), Error> {
        let mut matched_prompt = String::new();
        let mut output = String::new();
        let start_time = Instant::now();
        let mut seen_prompt = false;
        let mut last_data_time = Instant::now();

        loop {
            // 总体超时保护，防止命令永久挂死
            if start_time.elapsed() > Duration::from_secs(max_total_wait_secs) {
                return Err(anyhow!("wait_for_prompt timeout"));
            }

            match timeout(Duration::from_secs(60), channel.wait()).await {
                Ok(Some(ChannelMsg::Data { data })) => {
                    let text = String::from_utf8_lossy(&data);
                    output.push_str(&text);
                    last_data_time = Instant::now();

                    for prompt in &prompts {
                        if text.contains(prompt) {
                            matched_prompt = prompt.clone();
                            seen_prompt = true;
                        }
                    }
                }
                Ok(Some(ChannelMsg::Eof)) => break,
                Ok(Some(_)) => continue,
                Ok(None) => break,
                Err(_) => {
                    // ⏳ 没有新数据时，如果提示符已经出现，则等待一小段确认
                    if seen_prompt && last_data_time.elapsed() > Duration::from_millis(300) {
                        break;
                    }
                    // 否则继续等待（命令可能还在执行中）
                }
            }
        }

        Ok((matched_prompt, output))
    }
}