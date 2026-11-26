# 故障排查手册 (`docs/troubleshooting.md`)

## 1. OpenClash 正常运行，但受保护设备无法联网

1. **检查仪表盘状态**：执行 `openclash-killswitch status` 或打开 **LuCI → 服务 → OpenClash Kill Switch**。
   - 若状态为 `RECOVERING (恢复检测中)`：默认需要连续检测成功 **5 次**（约 10 秒）才解除第二层动态熔断，请稍候数秒。
   - 若状态为 `MANUAL_BLOCKED (手动熔断)`：曾手动点击了“紧急全局熔断”或设备级“独立手动熔断”，点击“恢复检测并解封”或执行 `openclash-killswitch unblock`。
   - 若状态为 `BLOCKED (已熔断)`：查看 `最近熔断原因`：
     - *出口 IP 不在允许白名单内*：检查“健康检测与出口 IP”是否启用了白名单且节点切换了新 IP。
     - *检测到 DIRECT 直连回退违规*：检查 OpenClash 是否切到了 `Direct` 模式或节点组选中了 `DIRECT`。
     - *SOCKS5 HTTPS 探测失败*：检查 OpenClash 的 SOCKS5 端口（默认 `7891`）是否开启或自定义覆盖端口是否填写错误。
2. **检查 TUN / Mixed 模式匹配**：
   - 执行 `openclash-killswitch diagnose` 确认识别的 `datapath_mode` 与 OpenClash 当前模式（`fake-ip` / `fake-ip-tun` / `fake-ip-mix`）一致。若修改了 OpenClash 自定义 TUN 网卡名，请在联动配置中同步填写 `tun_device`。

---

## 2. 修改配置后无法访问 LuCI 管理界面

1. 默认开启了 `allow_soft_router_admin=1`，始终保留对软路由 SSH(`22`) 与 LuCI(`80`/`443`) 的本地访问。
2. 若在修改危险网络选项前使用了 **60 秒限时确认应用**，无需任何操作，等待 60 秒后守护进程将**自动回滚**至上一份安全快照。
3. 若可通过串口/物理口登录终端，执行一键回滚：
   ```sh
   openclash-killswitch rollback
   ```

---

## 3. 执行 `openclash-killswitch stop` 后设备依然不能直连外网

- **这是符合安全设计的预期行为！**
- 根据核心防泄漏原则，`stop` 仅停止后台健康检测守护进程，**绝不删除第一层永久防直连基础保护规则（Layer 1）**。
- 如确需完全解除防泄漏规则让设备直连外网，必须执行带风险确认的显式指令：
  ```sh
  openclash-killswitch teardown --confirm-unprotected
  ```

---

## 4. 旁路由模式下仪表盘提示“存在绕过风险 / 仅旁路由路径受保护”

- 单网口同网段旁路由在物理拓扑上无法拦截终端直接发给主路由的数据帧。
- 请前往 **旁路由专项防护** 页面，选择您的主路由型号生成隔离规则并在主路由应用。实测将终端网关改为主路由无法上网后，在页面将“主路由隔离配置状态”设为“已配置并完成断流实测验证”，仪表盘即切换为绿色 **已保护**。
