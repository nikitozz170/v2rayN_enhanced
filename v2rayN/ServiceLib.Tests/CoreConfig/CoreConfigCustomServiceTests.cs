using System.Text.Json.Nodes;
using ServiceLib.Services.CoreConfig;
using ServiceLib.Tests.CoreConfig;

namespace ServiceLib.Tests.CoreConfig;

public class CoreConfigCustomServiceTests
{
    private const string SampleXrayConfig = """
        {
          "dns": {
            "tag": "dns-out",
            "servers": [
              "https://1.1.1.1/dns-query"
            ]
          },
          "inbounds": [
            {
              "tag": "socks",
              "port": 10808,
              "listen": "127.0.0.1",
              "protocol": "socks",
              "settings": {
                "udp": true,
                "auth": "noauth"
              },
              "sniffing": {
                "enabled": true,
                "destOverride": ["http", "tls", "quic"]
              }
            },
            {
              "tag": "http",
              "port": 10809,
              "listen": "127.0.0.1",
              "protocol": "http"
            }
          ],
          "outbounds": [
            {
              "tag": "proxy",
              "protocol": "vless",
              "settings": {
                "vnext": [
                  {
                    "address": "work.dragonmaw.online",
                    "port": 443
                  }
                ]
              }
            }
          ],
          "routing": {
            "rules": [
              {
                "ip": ["geoip:private"],
                "outboundTag": "direct"
              }
            ]
          },
          "remarks": "Test Netherlands"
        }
        """;

    private const string SampleSingboxConfig = """
        {
          "inbounds": [
            {
              "type": "socks",
              "tag": "socks-in",
              "listen": "127.0.0.1",
              "listen_port": 10808
            }
          ],
          "outbounds": [
            {
              "type": "vless",
              "tag": "proxy",
              "server": "work.dragonmaw.online",
              "server_port": 443
            }
          ]
        }
        """;

    [Test]
    public async Task GenerateClientCustomConfig_Xray_ShouldConvertSocksToMixed()
    {
        var config = CoreConfigTestFactory.CreateConfig(ECoreType.Xray);
        CoreConfigTestFactory.BindAppManagerConfig(config);

        var tempCustomFile = Path.GetTempFileName();
        var tempOutputFile = Path.GetTempFileName();
        try
        {
            await File.WriteAllTextAsync(tempCustomFile, SampleXrayConfig);

            var node = new ProfileItem
            {
                ConfigType = EConfigType.Custom,
                CoreType = ECoreType.Xray,
                Address = tempCustomFile,
                Remarks = "Test Netherlands"
            };

            var context = CoreConfigTestFactory.CreateContext(config, node, ECoreType.Xray);
            var service = new CoreConfigCustomService(config, context);

            var result = await service.GenerateClientCustomConfig(node, tempOutputFile);

            await result.Success.Should().BeTrue();
            var content = await File.ReadAllTextAsync(tempOutputFile);
            var jsonNode = JsonNode.Parse(content)!.AsObject();

            var inbounds = jsonNode["inbounds"]!.AsArray();
            var port10808 = inbounds.First(i => i!["port"]?.GetValue<int>() == 10808)!.AsObject();
            var port10809 = inbounds.First(i => i!["port"]?.GetValue<int>() == 10809)!.AsObject();

            // Port 10808 must be converted to mixed to support Windows system proxy HTTP CONNECT + SOCKS5
            await port10808["protocol"]!.GetValue<string>().Should().BeEqualTo("mixed");
            await port10808["sniffing"]!["enabled"]!.GetValue<bool>().Should().BeTrue();

            // Port 10809 remains http
            await port10809["protocol"]!.GetValue<string>().Should().BeEqualTo("http");

            // Outbounds are preserved and essential outbounds (dns, direct, block) are ensured
            var outbounds = jsonNode["outbounds"]!.AsArray();
            await outbounds.Any(o => o!["tag"]?.GetValue<string>() == "proxy").Should().BeTrue();
            await outbounds.Any(o => o!["tag"]?.GetValue<string>() == "dns-out" && o!["protocol"]?.GetValue<string>() == "dns").Should().BeTrue();
            await outbounds.Any(o => o!["tag"]?.GetValue<string>() == "dns" && o!["protocol"]?.GetValue<string>() == "dns").Should().BeTrue();
            await outbounds.Any(o => o!["tag"]?.GetValue<string>() == "direct" && o!["protocol"]?.GetValue<string>() == "freedom").Should().BeTrue();
            await outbounds.Any(o => o!["tag"]?.GetValue<string>() == "block" && o!["protocol"]?.GetValue<string>() == "blackhole").Should().BeTrue();
        }
        finally
        {
            File.Delete(tempCustomFile);
            File.Delete(tempOutputFile);
        }
    }

    [Test]
    public async Task GenerateClientCustomConfig_Xray_TunEnabled_ShouldInjectTunInboundAndRouting()
    {
        var config = CoreConfigTestFactory.CreateConfig(ECoreType.Xray);
        config.TunModeItem.EnableTun = true;
        CoreConfigTestFactory.BindAppManagerConfig(config);

        var tempCustomFile = Path.GetTempFileName();
        var tempOutputFile = Path.GetTempFileName();
        try
        {
            await File.WriteAllTextAsync(tempCustomFile, SampleXrayConfig);

            var node = new ProfileItem
            {
                ConfigType = EConfigType.Custom,
                CoreType = ECoreType.Xray,
                Address = tempCustomFile,
                Remarks = "Test Netherlands"
            };

            var baseContext = CoreConfigTestFactory.CreateContext(config, node, ECoreType.Xray);
            var context = baseContext with { IsTunEnabled = true };
            var service = new CoreConfigCustomService(config, context);

            var result = await service.GenerateClientCustomConfig(node, tempOutputFile);

            await result.Success.Should().BeTrue();
            var content = await File.ReadAllTextAsync(tempOutputFile);
            var jsonNode = JsonNode.Parse(content)!.AsObject();

            var inbounds = jsonNode["inbounds"]!.AsArray();
            // Should contain a tun inbound
            await inbounds.Any(i => i!["protocol"]?.GetValue<string>() == "tun").Should().BeTrue();

            // Should contain DNS routing rule for tun
            var rules = jsonNode["routing"]!["rules"]!.AsArray();
            await rules.Any(r => r!["inboundTag"] is JsonArray arr && arr.Any(t => t?.GetValue<string>() == "tun")).Should().BeTrue();

            // Outbounds must contain dns-out so Xray does not fail with "non existing outTag: dns-out"
            var outbounds = jsonNode["outbounds"]!.AsArray();
            await outbounds.Any(o => o!["tag"]?.GetValue<string>() == "dns-out" && o!["protocol"]?.GetValue<string>() == "dns").Should().BeTrue();
            await outbounds.Any(o => o!["tag"]?.GetValue<string>() == "dns" && o!["protocol"]?.GetValue<string>() == "dns").Should().BeTrue();
        }
        finally
        {
            File.Delete(tempCustomFile);
            File.Delete(tempOutputFile);
        }
    }

    [Test]
    public async Task GenerateClientCustomConfig_Singbox_ShouldConvertSocksToMixed()
    {
        var config = CoreConfigTestFactory.CreateConfig(ECoreType.sing_box);
        CoreConfigTestFactory.BindAppManagerConfig(config);

        var tempCustomFile = Path.GetTempFileName();
        var tempOutputFile = Path.GetTempFileName();
        try
        {
            await File.WriteAllTextAsync(tempCustomFile, SampleSingboxConfig);

            var node = new ProfileItem
            {
                ConfigType = EConfigType.Custom,
                CoreType = ECoreType.sing_box,
                Address = tempCustomFile,
                Remarks = "Test Singbox"
            };

            var context = CoreConfigTestFactory.CreateContext(config, node, ECoreType.sing_box);
            var service = new CoreConfigCustomService(config, context);

            var result = await service.GenerateClientCustomConfig(node, tempOutputFile);

            await result.Success.Should().BeTrue();
            var content = await File.ReadAllTextAsync(tempOutputFile);
            var jsonNode = JsonNode.Parse(content)!.AsObject();

            var inbounds = jsonNode["inbounds"]!.AsArray();
            var mixedInbound = inbounds.First(i => i!["listen_port"]?.GetValue<int>() == 10808)!.AsObject();

            await mixedInbound["type"]!.GetValue<string>().Should().BeEqualTo("mixed");
        }
        finally
        {
            File.Delete(tempCustomFile);
            File.Delete(tempOutputFile);
        }
    }

    [Test]
    public async Task ExtractServerAddressAndPort_Xray_ShouldExtractAddressAndPort()
    {
        var json = JsonNode.Parse(SampleXrayConfig)!.AsObject();
        var (address, port) = CoreConfigCustomService.ExtractServerAddressAndPort(json);

        await address.Should().BeEqualTo("work.dragonmaw.online");
        await port.Should().BeEqualTo(443);
    }

    [Test]
    public async Task ExtractServerAddressAndPort_Singbox_ShouldExtractAddressAndPort()
    {
        var json = JsonNode.Parse(SampleSingboxConfig)!.AsObject();
        var (address, port) = CoreConfigCustomService.ExtractServerAddressAndPort(json);

        await address.Should().BeEqualTo("work.dragonmaw.online");
        await port.Should().BeEqualTo(443);
    }

    [Test]
    public async Task GenerateClientCustomConfig_Xray_WithRoutingPreset_ShouldInjectRoutingRulesAndDirectDns()
    {
        var config = CoreConfigTestFactory.CreateConfig(ECoreType.Xray);
        CoreConfigTestFactory.BindAppManagerConfig(config);

        var tempCustomFile = Path.GetTempFileName();
        var tempOutputFile = Path.GetTempFileName();
        try
        {
            await File.WriteAllTextAsync(tempCustomFile, SampleXrayConfig);

            var node = new ProfileItem
            {
                ConfigType = EConfigType.Custom,
                CoreType = ECoreType.Xray,
                Address = tempCustomFile,
                Remarks = "Test Netherlands"
            };

            var context = CoreConfigTestFactory.CreateContext(config, node, ECoreType.Xray);

            var ruRuleSet = """
                [
                  {
                    "remarks": "Bypass Russian domains",
                    "outboundTag": "direct",
                    "domain": [
                      "geosite:category-ru",
                      "domain:ru"
                    ]
                  },
                  {
                    "remarks": "Bypass Russian IPs",
                    "outboundTag": "direct",
                    "ip": [
                      "geoip:ru"
                    ]
                  }
                ]
                """;
            context = context with
            {
                RoutingItem = new RoutingItem
                {
                    Remarks = "RUv1 - Всё кроме РФ",
                    RuleSet = ruRuleSet,
                    DomainStrategy = "IPIfNonMatch"
                }
            };

            var service = new CoreConfigCustomService(config, context);
            var result = await service.GenerateClientCustomConfig(node, tempOutputFile);

            if (!result.Success)
            {
                throw new Exception($"GenerateClientCustomConfig failed with: {result.Msg}");
            }
            await result.Success.Should().BeTrue();
            var content = await File.ReadAllTextAsync(tempOutputFile);
            var jsonNode = JsonNode.Parse(content)!.AsObject();

            var rules = jsonNode["routing"]!["rules"]!.AsArray();
            var hasDirectDomainRule = rules.Any(r => r!["outboundTag"]?.GetValue<string>() == "direct"
                && r!["domain"] is JsonArray arr && arr.Any(d => d?.GetValue<string>() == "geosite:category-ru"));
            await hasDirectDomainRule.Should().BeTrue();

            var hasDirectIpRule = rules.Any(r => r!["outboundTag"]?.GetValue<string>() == "direct"
                && r!["ip"] is JsonArray arr && arr.Any(i => i?.GetValue<string>() == "geoip:ru"));
            await hasDirectIpRule.Should().BeTrue();

            var dnsServers = jsonNode["dns"]!["servers"]!.AsArray();
            var directDns = dnsServers.FirstOrDefault(s => s is JsonObject so && so["tag"]?.GetValue<string>() == "direct-dns");
            await (directDns != null).Should().BeTrue();
            await directDns!["address"]?.GetValue<string>().Should().BeEqualTo("localhost");
        }
        finally
        {
            File.Delete(tempCustomFile);
            File.Delete(tempOutputFile);
        }
    }

    [Test]
    public async Task GenerateClientCustomSpeedtestConfig_Xray_ShouldConfigureSpeedtestInboundAndProxyRule()
    {
        var config = CoreConfigTestFactory.CreateConfig(ECoreType.Xray);
        var tempCustomFile = Path.GetTempFileName();
        var tempOutputFile = Path.GetTempFileName();
        try
        {
            await File.WriteAllTextAsync(tempCustomFile, SampleXrayConfig);

            var node = new ProfileItem
            {
                ConfigType = EConfigType.Custom,
                CoreType = ECoreType.Xray,
                Address = tempCustomFile,
                Remarks = "Test Netherlands"
            };

            var context = CoreConfigTestFactory.CreateContext(config, node, ECoreType.Xray);
            var service = new CoreConfigCustomService(config, context);

            var result = await service.GenerateClientCustomSpeedtestConfig(node, 10815, tempOutputFile);

            await result.Success.Should().BeTrue();
            var content = await File.ReadAllTextAsync(tempOutputFile);
            var jsonNode = JsonNode.Parse(content)!.AsObject();

            var inbounds = jsonNode["inbounds"]!.AsArray();
            var speedInbound = inbounds.FirstOrDefault(i => i!["tag"]?.GetValue<string>() == "speedtest_inbound");
            await (speedInbound != null).Should().BeTrue();
            await speedInbound!["port"]?.GetValue<int>().Should().BeEqualTo(10815);

            var rules = jsonNode["routing"]!["rules"]!.AsArray();
            var firstRule = rules[0]!.AsObject();
            await firstRule["inboundTag"]![0]!.GetValue<string>().Should().BeEqualTo("speedtest_inbound");
            await firstRule["outboundTag"]!.GetValue<string>().Should().BeEqualTo("proxy");
        }
        finally
        {
            File.Delete(tempCustomFile);
            File.Delete(tempOutputFile);
        }
    }

    [Test]
    public async Task GenerateClientCustomConfig_Singbox_WithRoutingPreset_ShouldInjectRoutingRules()
    {
        var config = CoreConfigTestFactory.CreateConfig(ECoreType.sing_box);
        CoreConfigTestFactory.BindAppManagerConfig(config);

        var tempCustomFile = Path.GetTempFileName();
        var tempOutputFile = Path.GetTempFileName();
        try
        {
            await File.WriteAllTextAsync(tempCustomFile, SampleSingboxConfig);

            var node = new ProfileItem
            {
                ConfigType = EConfigType.Custom,
                CoreType = ECoreType.sing_box,
                Address = tempCustomFile,
                Remarks = "Test Singbox"
            };

            var context = CoreConfigTestFactory.CreateContext(config, node, ECoreType.sing_box);
            var ruRuleSet = """
                [
                  {
                    "remarks": "Bypass Russian domains",
                    "outboundTag": "direct",
                    "domain": [
                      "geosite:category-ru",
                      "domain:ru"
                    ]
                  },
                  {
                    "remarks": "Bypass Russian IPs",
                    "outboundTag": "direct",
                    "ip": [
                      "geoip:ru"
                    ]
                  }
                ]
                """;
            context = context with
            {
                RoutingItem = new RoutingItem
                {
                    Remarks = "RUv1 - Всё кроме РФ",
                    RuleSet = ruRuleSet,
                    DomainStrategy = "IPIfNonMatch"
                }
            };

            var service = new CoreConfigCustomService(config, context);
            var result = await service.GenerateClientCustomConfig(node, tempOutputFile);

            await result.Success.Should().BeTrue();
            var content = await File.ReadAllTextAsync(tempOutputFile);
            var jsonNode = JsonNode.Parse(content)!.AsObject();

            var rules = jsonNode["route"]!["rules"]!.AsArray();
            var hasDirectDomainRule = rules.Any(r => r!["outbound"]?.GetValue<string>() == "direct"
                && r!["rule_set"] is JsonArray arr && arr.Any(d => d?.GetValue<string>() == "geosite-category-ru")
                && r!["domain_suffix"] is JsonArray ds && ds.Any(d => d?.GetValue<string>() == "ru"));
            await hasDirectDomainRule.Should().BeTrue();

            var hasDirectIpRule = rules.Any(r => r!["outbound"]?.GetValue<string>() == "direct"
                && r!["rule_set"] is JsonArray arr && arr.Any(i => i?.GetValue<string>() == "geoip-ru"));
            await hasDirectIpRule.Should().BeTrue();

            var ruleSets = jsonNode["route"]!["rule_set"]!.AsArray();
            await ruleSets.Any(rs => rs!["tag"]?.GetValue<string>() == "geosite-category-ru").Should().BeTrue();
            await ruleSets.Any(rs => rs!["tag"]?.GetValue<string>() == "geoip-ru").Should().BeTrue();
        }
        finally
        {
            File.Delete(tempCustomFile);
            File.Delete(tempOutputFile);
        }
    }

    [Test]
    public async Task ExtractCustomServerInfo_Xray_ShouldExtractProtocolAddressPortAndSecurity()
    {
        var xrayWithStream = """
            {
              "outbounds": [
                {
                  "tag": "proxy",
                  "protocol": "vless",
                  "settings": {
                    "vnext": [
                      {
                        "address": "work.dragonmaw.online",
                        "port": 443
                      }
                    ]
                  },
                  "streamSettings": {
                    "network": "tcp",
                    "security": "reality"
                  }
                }
              ]
            }
            """;
        var json = JsonNode.Parse(xrayWithStream)!.AsObject();
        var info = CoreConfigCustomService.ExtractCustomServerInfo(json);

        await info.Address.Should().BeEqualTo("work.dragonmaw.online");
        await info.Port.Should().BeEqualTo(443);
        await info.Protocol.Should().BeEqualTo("VLESS");
        await info.Network.Should().BeEqualTo("tcp");
        await info.StreamSecurity.Should().BeEqualTo("reality");
    }

    [Test]
    public async Task ExtractCustomServerInfo_Singbox_Hysteria2_ShouldExtractProtocolAddressAndPort()
    {
        var hy2Json = """
            {
              "outbounds": [
                {
                  "type": "hysteria2",
                  "tag": "proxy",
                  "server": "hy2.example.com",
                  "server_port": 8443,
                  "password": "secret_password"
                }
              ]
            }
            """;
        var json = JsonNode.Parse(hy2Json)!.AsObject();
        var info = CoreConfigCustomService.ExtractCustomServerInfo(json);

        await info.Address.Should().BeEqualTo("hy2.example.com");
        await info.Port.Should().BeEqualTo(8443);
        await info.Protocol.Should().BeEqualTo("Hysteria2");
    }

    [Test]
    public async Task FormatProtocolName_ShouldFormatStandardProtocols()
    {
        await CoreConfigCustomService.FormatProtocolName("vless").Should().BeEqualTo("VLESS");
        await CoreConfigCustomService.FormatProtocolName("vmess").Should().BeEqualTo("VMess");
        await CoreConfigCustomService.FormatProtocolName("trojan").Should().BeEqualTo("Trojan");
        await CoreConfigCustomService.FormatProtocolName("shadowsocks").Should().BeEqualTo("Shadowsocks");
        await CoreConfigCustomService.FormatProtocolName("hysteria2").Should().BeEqualTo("Hysteria2");
        await CoreConfigCustomService.FormatProtocolName("wireguard").Should().BeEqualTo("WireGuard");
        await CoreConfigCustomService.FormatProtocolName("tuic").Should().BeEqualTo("TUIC");
        await CoreConfigCustomService.FormatProtocolName(null).Should().BeEqualTo("Custom");
    }

    [Test]
    public async Task ProfileItemModel_CustomConfig_ShouldFormatConfigTypeAndAddress()
    {
        var model = new ProfileItemModel
        {
            ConfigType = EConfigType.Custom,
            Remarks = "My Server",
            Address = "work.dragonmaw.online, JSON",
            Port = 443,
            ConfigTypeVal = "VLESS (C)",
            IsActive = false
        };

        await model.ConfigTypeVal.Should().BeEqualTo("VLESS (C)");
        await model.Address.Should().BeEqualTo("work.dragonmaw.online, JSON");
        await model.Port.Should().BeEqualTo(443);

        // Verify IsActive can be updated reactively
        model.IsActive = true;
        await model.IsActive.Should().BeTrue();

        // Normal server model without ConfigTypeVal set defaults to enum name
        var normalModel = new ProfileItemModel
        {
            ConfigType = EConfigType.VLESS,
            Address = "1.2.3.4",
            Port = 443
        };
        await normalModel.ConfigTypeVal.Should().BeEqualTo("VLESS");
    }

    [Test]
    public async Task GenerateClientCustomConfig_WithNullFileName_ShouldReturnData()
    {
        var config = CoreConfigTestFactory.CreateConfig(ECoreType.Xray);
        CoreConfigTestFactory.BindAppManagerConfig(config);

        var tempCustomFile = Path.GetTempFileName();
        try
        {
            await File.WriteAllTextAsync(tempCustomFile, SampleXrayConfig);
            var node = new ProfileItem
            {
                ConfigType = EConfigType.Custom,
                CoreType = ECoreType.Xray,
                Address = tempCustomFile,
                Remarks = "Clipboard Export"
            };

            var context = CoreConfigTestFactory.CreateContext(config, node, ECoreType.Xray);
            var service = new CoreConfigCustomService(config, context);

            var result = await service.GenerateClientCustomConfig(node, null);

            await result.Success.Should().BeTrue();
            var content = result.Data?.ToString();
            await (!string.IsNullOrEmpty(content)).Should().BeTrue();
            var jsonNode = JsonNode.Parse(content!)!.AsObject();
            var port10808 = jsonNode["inbounds"]!.AsArray().First(i => i!["port"]?.GetValue<int>() == 10808)!.AsObject();
            await port10808["protocol"]!.GetValue<string>().Should().BeEqualTo("mixed");
        }
        finally
        {
            File.Delete(tempCustomFile);
        }
    }

    [Test]
    public async Task GenerateClientCustomConfig_TrailingCommaAndStringPort_AndNonV2rayCore_ShouldHandleSafely()
    {
        var config = CoreConfigTestFactory.CreateConfig(ECoreType.Xray);
        CoreConfigTestFactory.BindAppManagerConfig(config);

        var jsonWithCommentsAndTrailingCommas = """
            {
              // user comment
              "inbounds": [
                {
                  "tag": "socks",
                  "port": "10808",
                  "listen": "0.0.0.0",
                  "protocol": "socks",
                },
              ],
              "outbounds": [
                {
                  "tag": "proxy",
                  "protocol": "vless",
                  "settings": { "vnext": [{ "address": "example.com", "port": "443", },], },
                },
              ],
              "dns": {
                "servers": ["localhost", "1.1.1.1"],
              },
            }
            """;

        var tempCustomFile = Path.GetTempFileName();
        var tempOutputFile = Path.GetTempFileName();
        var tempTuicFile = Path.GetTempFileName();
        var tempTuicOut = Path.GetTempFileName();
        try
        {
            await File.WriteAllTextAsync(tempCustomFile, jsonWithCommentsAndTrailingCommas);
            var xrayNode = new ProfileItem
            {
                ConfigType = EConfigType.Custom,
                CoreType = ECoreType.Xray,
                Address = tempCustomFile,
                Remarks = "JSONC"
            };
            var xrayContext = CoreConfigTestFactory.CreateContext(config, xrayNode, ECoreType.Xray) with
            {
                RoutingItem = new RoutingItem
                {
                    RuleSet = """[{"outboundTag":"direct","domain":["domain:ru"]}]"""
                }
            };
            var xrayRes = await new CoreConfigCustomService(config, xrayContext).GenerateClientCustomConfig(xrayNode, tempOutputFile);
            await xrayRes.Success.Should().BeTrue();

            var parsed = JsonNode.Parse(await File.ReadAllTextAsync(tempOutputFile))!.AsObject();
            var mixed = parsed["inbounds"]!.AsArray().First(i => i!["protocol"]?.GetValue<string>() == "mixed")!.AsObject();
            // AllowLANConn is false, so explicit 0.0.0.0 in template must tighten back to 127.0.0.1
            await mixed["listen"]!.GetValue<string>().Should().BeEqualTo("127.0.0.1");
            // Scoped direct-dns must still be prepended even if catch-all "localhost" existed
            await parsed["dns"]!["servers"]!.AsArray().Any(s => s is JsonObject so && so["tag"]?.GetValue<string>() == "direct-dns").Should().BeTrue();

            // Non-V2ray/sing-box JSON custom config (e.g., tuic) must pass through untouched
            var tuicRaw = "{\"relay\":{\"server\":\"1.2.3.4:443\"},\"local\":{\"server\":\"127.0.0.1:1080\"}}";
            await File.WriteAllTextAsync(tempTuicFile, tuicRaw);
            var tuicNode = new ProfileItem
            {
                ConfigType = EConfigType.Custom,
                CoreType = ECoreType.tuic,
                Address = tempTuicFile,
                Remarks = "TUIC Custom"
            };
            var tuicContext = CoreConfigTestFactory.CreateContext(config, tuicNode, ECoreType.tuic);
            var tuicRes = await new CoreConfigCustomService(config, tuicContext).GenerateClientCustomConfig(tuicNode, tempTuicOut);
            await tuicRes.Success.Should().BeTrue();
            var tuicOut = await File.ReadAllTextAsync(tempTuicOut);
            await tuicOut.Should().BeEqualTo(tuicRaw);
        }
        finally
        {
            File.Delete(tempCustomFile);
            File.Delete(tempOutputFile);
            File.Delete(tempTuicFile);
            File.Delete(tempTuicOut);
        }
    }

    [Test]
    public async Task GenerateClientCustomConfig_Singbox_TunMacOs_ShouldSetInterfaceNullAndDropLoopRule()
    {
        var config = CoreConfigTestFactory.CreateConfigWithTun(ECoreType.sing_box, enableIPv6Address: false);
        CoreConfigTestFactory.BindAppManagerConfig(config);

        var tempCustomFile = Path.GetTempFileName();
        var tempOutputFile = Path.GetTempFileName();
        try
        {
            await File.WriteAllTextAsync(tempCustomFile, SampleSingboxConfig);
            var node = new ProfileItem
            {
                ConfigType = EConfigType.Custom,
                CoreType = ECoreType.sing_box,
                Address = tempCustomFile,
                Remarks = "Singbox TUN"
            };

            var context = CoreConfigTestFactory.CreateContext(config, node, ECoreType.sing_box) with
            {
                IsTunEnabled = true,
                IsMacOS = true
            };
            var result = await new CoreConfigCustomService(config, context).GenerateClientCustomConfig(node, tempOutputFile);

            await result.Success.Should().BeTrue();
            var jsonNode = JsonNode.Parse(await File.ReadAllTextAsync(tempOutputFile))!.AsObject();
            var tunInbound = jsonNode["inbounds"]!.AsArray().First(i => i!["type"]?.GetValue<string>() == "tun")!.AsObject();
            await (tunInbound["interface_name"] == null).Should().BeTrue();
            await jsonNode["route"]!["auto_detect_interface"]!.GetValue<bool>().Should().BeTrue();

            var rules = jsonNode["route"]!["rules"]!.AsArray();
            await rules.Any(r => r!["action"]?.GetValue<string>() == "reject" && r!["method"]?.GetValue<string>() == "drop").Should().BeTrue();
            await rules.Any(r => r!["action"]?.GetValue<string>() == "hijack-dns").Should().BeTrue();
        }
        finally
        {
            File.Delete(tempCustomFile);
            File.Delete(tempOutputFile);
        }
    }

    [Test]
    public async Task GenerateClientSpeedtestConfig_Batch_CustomProfiles_ShouldPreserveOutboundDetails()
    {
        var xrayConfig = CoreConfigTestFactory.CreateConfig(ECoreType.Xray);
        CoreConfigTestFactory.BindAppManagerConfig(xrayConfig);

        var tempXrayFile = Path.GetTempFileName();
        var tempSingboxFile = Path.GetTempFileName();
        try
        {
            await File.WriteAllTextAsync(tempXrayFile, SampleXrayConfig);
            var xrayCustomNode = new ProfileItem
            {
                IndexId = "custom-xray-1",
                ConfigType = EConfigType.Custom,
                CoreType = ECoreType.Xray,
                Address = tempXrayFile,
                Remarks = "Custom Xray"
            };
            var xrayContext = CoreConfigTestFactory.CreateContext(xrayConfig, xrayCustomNode, ECoreType.Xray);
            var xrayTestItems = new List<ServerTestItem>
            {
                new() { IndexId = xrayCustomNode.IndexId, ConfigType = EConfigType.Custom, CoreType = ECoreType.Xray }
            };
            var xrayResult = new CoreConfigV2rayService(xrayContext).GenerateClientSpeedtestConfig(xrayTestItems);
            await xrayResult.Success.Should().BeTrue();
            var xrayJson = JsonNode.Parse(xrayResult.Data!.ToString()!)!.AsObject();
            var vnextAddr = xrayJson["outbounds"]![0]!["settings"]!["vnext"]![0]!["address"]?.GetValue<string>();
            await vnextAddr.Should().BeEqualTo("work.dragonmaw.online");

            var singboxWithSelector = """
                {
                  "outbounds": [
                    { "type": "selector", "tag": "proxy", "outbounds": ["vless-main"] },
                    { "type": "vless", "tag": "vless-main", "server": "sb.example.com", "server_port": 443 }
                  ]
                }
                """;
            await File.WriteAllTextAsync(tempSingboxFile, singboxWithSelector);
            var sbConfig = CoreConfigTestFactory.CreateConfig(ECoreType.sing_box);
            CoreConfigTestFactory.BindAppManagerConfig(sbConfig);
            var sbCustomNode = new ProfileItem
            {
                IndexId = "custom-sb-1",
                ConfigType = EConfigType.Custom,
                CoreType = ECoreType.sing_box,
                Address = tempSingboxFile,
                Remarks = "Custom SB"
            };
            var sbContext = CoreConfigTestFactory.CreateContext(sbConfig, sbCustomNode, ECoreType.sing_box);
            var sbTestItems = new List<ServerTestItem>
            {
                new() { IndexId = sbCustomNode.IndexId, ConfigType = EConfigType.Custom, CoreType = ECoreType.sing_box }
            };
            var sbResult = new CoreConfigSingboxService(sbContext).GenerateClientSpeedtestConfig(sbTestItems);
            await sbResult.Success.Should().BeTrue();
            var sbJson = JsonNode.Parse(sbResult.Data!.ToString()!)!.AsObject();
            var sbServer = sbJson["outbounds"]![0]!["server"]?.GetValue<string>();
            await sbServer.Should().BeEqualTo("sb.example.com");
        }
        finally
        {
            File.Delete(tempXrayFile);
            File.Delete(tempSingboxFile);
        }
    }

    [Test]
    public async Task GenerateClientCustomSpeedtestConfig_Singbox_ShouldStripExperimentalState()
    {
        var config = CoreConfigTestFactory.CreateConfig(ECoreType.sing_box);
        var tempCustomFile = Path.GetTempFileName();
        var tempOutputFile = Path.GetTempFileName();
        try
        {
            var customWithState = """
                {
                  "experimental": {
                    "clash_api": { "external_controller": "127.0.0.1:9090" },
                    "cache_file": { "enabled": true, "path": "cache.db" }
                  },
                  "outbounds": [
                    { "type": "vless", "tag": "proxy", "server": "work.dragonmaw.online", "server_port": 443 }
                  ]
                }
                """;
            await File.WriteAllTextAsync(tempCustomFile, customWithState);
            var node = new ProfileItem
            {
                ConfigType = EConfigType.Custom,
                CoreType = ECoreType.sing_box,
                Address = tempCustomFile,
                Remarks = "SB State"
            };
            var context = CoreConfigTestFactory.CreateContext(config, node, ECoreType.sing_box);
            var result = await new CoreConfigCustomService(config, context).GenerateClientCustomSpeedtestConfig(node, 10816, tempOutputFile);

            await result.Success.Should().BeTrue();
            var jsonNode = JsonNode.Parse(await File.ReadAllTextAsync(tempOutputFile))!.AsObject();
            await (jsonNode["experimental"]?["clash_api"] == null).Should().BeTrue();
            await (jsonNode["experimental"]?["cache_file"] == null).Should().BeTrue();
        }
        finally
        {
            File.Delete(tempCustomFile);
            File.Delete(tempOutputFile);
        }
    }

    [Test]
    public async Task ExtractCustomServerInfo_AndDisplayInfo_ShouldHandleEdgeCases()
    {
        var wgIpv6 = JsonNode.Parse("""
            {
              "outbounds": [
                {
                  "tag": "proxy",
                  "protocol": "wireguard",
                  "settings": { "peers": [{ "endpoint": "[2001:db8::1]:51820" }] }
                }
              ]
            }
            """)!.AsObject();
        var wgInfo = CoreConfigCustomService.ExtractCustomServerInfo(wgIpv6);
        await wgInfo.Address.Should().BeEqualTo("2001:db8::1");
        await wgInfo.Port.Should().BeEqualTo(51820);
        await wgInfo.Protocol.Should().BeEqualTo("WireGuard");

        var xrayHysteria = JsonNode.Parse("""
            {
              "outbounds": [
                {
                  "tag": "proxy",
                  "protocol": "hysteria",
                  "settings": { "address": "hy.example.com", "port": 8443 }
                }
              ]
            }
            """)!.AsObject();
        var hyInfo = CoreConfigCustomService.ExtractCustomServerInfo(xrayHysteria);
        await hyInfo.Address.Should().BeEqualTo("hy.example.com");
        await hyInfo.Port.Should().BeEqualTo(8443);

        var tempYamlFile = Path.GetTempFileName();
        try
        {
            await File.WriteAllTextAsync(tempYamlFile, "mixed-port: 7890\nproxies:\n  - name: test\n");
            var display = CoreConfigCustomService.GetProfileDisplayInfo(EConfigType.Custom, tempYamlFile, 0, null, null);
            await display.ConfigTypeVal.Should().BeEqualTo("Custom");
            await display.Address.Should().BeEqualTo(tempYamlFile);
            await display.HasEndpoint.Should().BeFalse();
        }
        finally
        {
            File.Delete(tempYamlFile);
        }
    }

    [Test]
    public async Task GenerateClientCustomConfig_Clash_WithNullFileName_ShouldReturnYamlData()
    {
        var config = CoreConfigTestFactory.CreateConfig(ECoreType.mihomo);
        CoreConfigTestFactory.BindAppManagerConfig(config);

        var tempYamlFile = Path.GetTempFileName();
        try
        {
            var clashYaml = """
                port: 7890
                proxies:
                  - name: "Demo"
                    type: socks5
                    server: 127.0.0.1
                    port: 1080
                """;
            await File.WriteAllTextAsync(tempYamlFile, clashYaml);
            var node = new ProfileItem
            {
                ConfigType = EConfigType.Custom,
                CoreType = ECoreType.mihomo,
                Address = tempYamlFile,
                Remarks = "Clash Export"
            };

            var service = new CoreConfigClashService(config, false);
            var result = await service.GenerateClientCustomConfig(node, null);

            await result.Success.Should().BeTrue();
            var yamlOut = result.Data?.ToString() ?? string.Empty;
            await yamlOut.Contains("mixed-port:").Should().BeTrue();
        }
        finally
        {
            File.Delete(tempYamlFile);
        }
    }

    [Test]
    public async Task GenerateClientCustomConfig_Singbox_AdvancedRulesAndOrdering_ShouldInsertBeforeCatchAll()
    {
        var config = CoreConfigTestFactory.CreateConfig(ECoreType.sing_box);
        CoreConfigTestFactory.BindAppManagerConfig(config);

        var baseConfig = """
            {
              "outbounds": [
                { "type": "vless", "tag": "proxy", "server": "example.com", "server_port": 443 }
              ],
              "route": {
                "rules": [
                  { "action": "sniff" },
                  { "outbound": "proxy" }
                ]
              }
            }
            """;

        var tempCustomFile = Path.GetTempFileName();
        var tempOutputFile = Path.GetTempFileName();
        try
        {
            await File.WriteAllTextAsync(tempCustomFile, baseConfig);
            var node = new ProfileItem
            {
                ConfigType = EConfigType.Custom,
                CoreType = ECoreType.sing_box,
                Address = tempCustomFile,
                Remarks = "Advanced SB Rules"
            };

            var advancedRules = """
                [
                  {
                    "remarks": "Regex + negated IP + path",
                    "outboundTag": "direct",
                    "domain": ["regexp:^example\\."],
                    "ip": ["!10.0.0.0/8"],
                    "process": ["/usr/bin/curl"]
                  }
                ]
                """;
            var context = CoreConfigTestFactory.CreateContext(config, node, ECoreType.sing_box) with
            {
                RoutingItem = new RoutingItem { RuleSet = advancedRules }
            };
            var result = await new CoreConfigCustomService(config, context).GenerateClientCustomConfig(node, tempOutputFile);

            await result.Success.Should().BeTrue();
            var rules = JsonNode.Parse(await File.ReadAllTextAsync(tempOutputFile))!["route"]!["rules"]!.AsArray();
            // User rules must be inserted after sniff (idx 0) and before catch-all outbound:"proxy" (last)
            await rules[0]!["action"]!.GetValue<string>().Should().BeEqualTo("sniff");
            await rules[^1]!["outbound"]!.GetValue<string>().Should().BeEqualTo("proxy");
            await rules.Any(r => r!["domain_regex"] is JsonArray).Should().BeTrue();
            await rules.Any(r => r!["type"]?.GetValue<string>() == "logical").Should().BeTrue();
            await rules.Any(r => r!["process_path"] is JsonArray).Should().BeTrue();
        }
        finally
        {
            File.Delete(tempCustomFile);
            File.Delete(tempOutputFile);
        }
    }

    [Test]
    public async Task ProfilesSelectViewModel_SortServer_ConfigType_ShouldSortByConfigTypeVal()
    {
        var config = CoreConfigTestFactory.CreateConfig(ECoreType.Xray);
        CoreConfigTestFactory.BindAppManagerConfig(config);

        var vm = new ServiceLib.ViewModels.ProfilesSelectViewModel();
        vm.ProfileItems.ReplaceRange(
        [
            new ProfileItemModel { IndexId = "1", ConfigType = EConfigType.Custom, ConfigTypeVal = "VMess (C)" },
            new ProfileItemModel { IndexId = "2", ConfigType = EConfigType.Custom, ConfigTypeVal = "Hysteria2 (C)" },
            new ProfileItemModel { IndexId = "3", ConfigType = EConfigType.Custom, ConfigTypeVal = "VLESS (C)" },
        ]);

        vm.SortServer("ConfigType");

        await vm.ProfileItems[0].ConfigTypeVal.Should().BeEqualTo("Hysteria2 (C)");
        await vm.ProfileItems[1].ConfigTypeVal.Should().BeEqualTo("VLESS (C)");
        await vm.ProfileItems[2].ConfigTypeVal.Should().BeEqualTo("VMess (C)");
    }
}
