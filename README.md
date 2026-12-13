# vpngate-jp-pool

日本家宽节点池订阅，韩国池只做紧急兜底。

- `vpngate-pool.yaml`：Mihomo `proxy-providers` 格式的节点池，
  由 GitHub Actions 每 6 小时自动重生成。只含 TCP 型 OpenVPN 节点，
  需经机场等前置跳板拨号（`dialer-proxy`），国内直连基本不通。
- `generate_pool.py`：生成器（仅标准库）。数据来自 VPN Gate
  （筑波大学公开学术项目）公开清单，官方接口不可达时用 HTTPS
  镜像兜底；按 ip-api 的 hosting/proxy 标记排位，机房段与
  public-vpn 公共中继只作备胎；生成失败不覆盖上一份好池子。
- `main-profile.yaml`：FlClash / Mihomo（内核 >= 1.19.34）主配置
  模板。导入前把 `__AIRPORT_SUB_URL__` 换成自己的机场订阅链接；
  节点池地址已填好，就是本仓库 `vpngate-pool.yaml` 的 raw 链接。
  填好机场链接的版本不要外传或上传。

节点是志愿者家里的电脑，出口为日本/韩国居民宽带。重要账号、
密码、支付不要走这条线；注册/登录时在「日本钉死」组手动选定
一个节点全程不换。
