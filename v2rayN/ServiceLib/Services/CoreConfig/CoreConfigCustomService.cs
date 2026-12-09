using System.Net.Sockets;
using System.Text.Json.Nodes;
using ServiceLib.Models.CoreConfigs;

namespace ServiceLib.Services.CoreConfig;

/// <summary>
/// Service for processing and adapting custom configuration files (Xray, sing-box)
/// so that system proxy, TUN mode, and inbound traffic interception work correctly.
/// </summary>
public class CoreConfigCustomService(Config config, CoreConfigContext context)
{
    private static readonly string _tag = "CoreConfigCustomService";

    public async Task<RetResult> GenerateClientCustomConfig(ProfileItem node, string? fileName)
    {
        var ret = new RetResult();
        if (node == null)
        {
            ret.Msg = ResUI.CheckServerSettings;
            return ret;
        }

        ret.Msg = ResUI.InitialConfiguration;

        try
        {
            if (fileName.IsNotEmpty() && File.Exists(fileName))
            {
                File.SetAttributes(fileName, FileAttributes.Normal);
                File.Delete(fileName);
            }

            var addressFileName = node.Address;
            if (addressFileName.IsNullOrEmpty())
            {
                ret.Msg = ResUI.FailedGenDefaultConfiguration;
                return ret;
            }
            if (!File.Exists(addressFileName))
            {
                addressFileName = Utils.GetConfigPath(addressFileName);
            }
            if (!File.Exists(addressFileName))
            {
                ret.Msg = ResUI.FailedGenDefaultConfiguration;
                return ret;
            }

            var fileContent = await File.ReadAllTextAsync(addressFileName);
            var jsonNode = JsonUtils.ParseJson(fileContent);
            var isV2rayLikeCore = node.CoreType is null or ECoreType.Xray or ECoreType.v2fly or ECoreType.v2fly_v5;

            if (jsonNode is JsonObject jsonObject && (node.CoreType == ECoreType.sing_box || isV2rayLikeCore))
            {
                if (node.CoreType == ECoreType.sing_box)
                {
                    ModifyCustomSingboxConfig(jsonObject);
                }
                else
                {
                    ModifyCustomV2rayConfig(jsonObject);
                }

                var modifiedContent = JsonUtils.Serialize(jsonObject);
                ret.Data = modifiedContent;
                if (fileName.IsNotEmpty())
                {
                    await File.WriteAllTextAsync(fileName, modifiedContent);
                }
            }
            else
            {
                ret.Data = fileContent;
                if (fileName.IsNotEmpty())
                {
                    File.Copy(addressFileName, fileName);
                    File.SetAttributes(fileName, FileAttributes.Normal);
                }
            }

            if (fileName.IsNotEmpty() && !File.Exists(fileName))
            {
                ret.Msg = ResUI.FailedGenDefaultConfiguration;
                return ret;
            }

            ret.Msg = string.Format(ResUI.SuccessfulConfiguration, "");
            ret.Success = true;
            return ret;
        }
        catch (Exception ex)
        {
            Logging.SaveLog(_tag, ex);
            ret.Msg = ResUI.FailedGenDefaultConfiguration;
            return ret;
        }
    }

    private static string GetUniqueInboundTag(JsonArray inbounds, string preferredTag)
    {
        var usedTags = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var inb in inbounds)
        {
            if (inb is JsonObject obj)
            {
                var t = obj["tag"]?.ToString();
                if (!string.IsNullOrEmpty(t))
                {
                    usedTags.Add(t);
                }
            }
        }

        if (!usedTags.Contains(preferredTag))
        {
            return preferredTag;
        }

        var candidate = $"v2rayn_{preferredTag}";
        var suffix = 1;
        while (usedTags.Contains(candidate))
        {
            candidate = $"v2rayn_{preferredTag}_{suffix++}";
        }
        return candidate;
    }

    private void ModifyCustomV2rayConfig(JsonObject jsonObject)
    {
        var localPort = AppManager.Instance.GetLocalPort(EInboundProtocol.socks);
        var inboundConf = config.Inbound.FirstOrDefault();
        var allowLan = inboundConf?.AllowLANConn ?? false;
        var listenIp = allowLan ? "0.0.0.0" : Global.Loopback;

        if (jsonObject["inbounds"] is not JsonArray inbounds)
        {
            inbounds = [];
            jsonObject["inbounds"] = inbounds;
        }

        // 1. Ensure primary inbound on localPort supports mixed mode (both SOCKS5 and HTTP proxy)
        JsonObject? matchedInbound = null;
        foreach (var inb in inbounds)
        {
            if (inb is JsonObject obj && TryGetJsonInt(obj["port"]) == localPort)
            {
                matchedInbound = obj;
                break;
            }
        }

        if (matchedInbound != null)
        {
            var proto = matchedInbound["protocol"]?.ToString();
            if (proto is "socks" or "http")
            {
                matchedInbound["protocol"] = nameof(EInboundProtocol.mixed);
            }

            matchedInbound["listen"] = listenIp;
            EnsureV2raySniffing(matchedInbound, inboundConf);
        }
        else
        {
            var newInbound = new JsonObject
            {
                ["tag"] = GetUniqueInboundTag(inbounds, nameof(EInboundProtocol.socks)),
                ["port"] = localPort,
                ["listen"] = listenIp,
                ["protocol"] = nameof(EInboundProtocol.mixed),
                ["settings"] = new JsonObject
                {
                    ["udp"] = inboundConf?.UdpEnabled ?? true,
                    ["auth"] = "noauth"
                }
            };
            EnsureV2raySniffing(newInbound, inboundConf);
            inbounds.Insert(0, newInbound);
        }

        // 2. Ensure essential outbounds (dns, direct, block) are present
        EnsureV2rayOutbounds(jsonObject);

        // 3. Inject TUN mode if enabled
        if (context.IsTunEnabled)
        {
            ApplyV2rayTun(jsonObject, inbounds);
        }

        // 4. Apply user routing rules (e.g. RUv1, direct domestic domains, etc.)
        ApplyV2rayRouting(jsonObject);

        // 5. Enable metrics/stats when statistics or real-time speed is enabled
        ApplyV2rayStatistics(jsonObject);
    }

    private void ApplyV2rayStatistics(JsonObject jsonObject)
    {
        if (!(config.GuiItem.EnableStatistics || config.GuiItem.DisplayRealTimeSpeed)
            || AppManager.Instance.StatePort <= 0)
        {
            return;
        }

        jsonObject["stats"] ??= new JsonObject();
        jsonObject["metrics"] = new JsonObject
        {
            ["listen"] = $"{Global.Loopback}:{AppManager.Instance.StatePort}"
        };

        if (jsonObject["policy"] is not JsonObject policy)
        {
            policy = new JsonObject();
            jsonObject["policy"] = policy;
        }
        if (policy["system"] is not JsonObject systemPolicy)
        {
            systemPolicy = new JsonObject();
            policy["system"] = systemPolicy;
        }
        systemPolicy["statsOutboundDownlink"] = true;
        systemPolicy["statsOutboundUplink"] = true;
    }

    private static void EnsureV2raySniffing(JsonObject inboundObj, InItem? inboundConf)
    {
        if (inboundObj["sniffing"] is not JsonObject sniffing)
        {
            sniffing = new JsonObject
            {
                ["enabled"] = inboundConf?.SniffingEnabled ?? true,
                ["destOverride"] = JsonUtils.SerializeToArray(["http", "tls", "quic"]),
                ["routeOnly"] = inboundConf?.RouteOnly ?? false
            };
            inboundObj["sniffing"] = sniffing;
        }
        else
        {
            if (sniffing["enabled"] == null)
            {
                sniffing["enabled"] = true;
            }
            if (sniffing["destOverride"] == null)
            {
                sniffing["destOverride"] = JsonUtils.SerializeToArray(["http", "tls", "quic"]);
            }
        }
    }

    private void ApplyV2rayTun(JsonObject jsonObject, JsonArray inbounds)
    {
        if (config.TunModeItem.Mtu <= 0)
        {
            config.TunModeItem.Mtu = Global.TunMtus.First();
        }
        var tunInbound = JsonUtils.Deserialize<Inbounds4Ray>(EmbedUtils.GetEmbedText(Global.V2raySampleTunInbound)) ?? new Inbounds4Ray();
        tunInbound.settings.name = context.IsMacOS ? $"utun{new Random().Next(99)}" : "xray_tun";
        tunInbound.settings.MTU = config.TunModeItem.Mtu;

        var address = config.TunModeItem.IPv4Address.NullIfEmpty() ?? Global.TunIPv4Address.First();
        tunInbound.settings.gateway = [address];
        var routeIPv6 = config.TunModeItem.EnableIPv6Address || context.HasGlobalIPv6Address;
        tunInbound.settings.autoSystemRoutingTable = routeIPv6
            ? ["0.0.0.0/0", "::/0"]
            : ["0.0.0.0/0"];
        if (config.TunModeItem.EnableIPv6Address == true)
        {
            var address6 = config.TunModeItem.IPv6Address.NullIfEmpty() ?? Global.TunIPv6Address.First();
            tunInbound.settings.gateway.Add(address6);
        }

        var bindInterface = NetworkUtils.GetRealBindInterfaceName(config.CoreBasicItem.BindInterface);
        if (!bindInterface.IsNullOrEmpty())
        {
            tunInbound.settings.autoOutboundsInterface = bindInterface;
        }
        tunInbound.sniffing = new Sniffing4Ray
        {
            enabled = true,
            destOverride = ["http", "tls", "quic"],
            routeOnly = true
        };

        if (context.IsWindows && config.TunModeItem.StrictRoute == true)
        {
            tunInbound.settings.autoSystemWfpBlockLeak = ["dns", "misconfigtun"];
        }
        if (context.IsLinux)
        {
            tunInbound.settings.autoSystemDnsToGateway = true;
        }

        if (config.TunModeItem.RouteExcludeAddress is { Count: > 0 })
        {
            try
            {
                var wholeInternet = IPNetwork2.Parse("0.0.0.0/0");
                var wholeInternetV6 = IPNetwork2.Parse("::/0");

                var excludeList = config.TunModeItem.RouteExcludeAddress.Select(IPNetwork2.Parse)
                    .Where(x => x != null).ToList();

                var includeList = new List<IPNetwork2> { wholeInternet };
                var includeListV6 = routeIPv6
                    ? new List<IPNetwork2> { wholeInternetV6 }
                    : new List<IPNetwork2>();

                foreach (var exclude in excludeList)
                {
                    var temp = new List<IPNetwork2>();
                    if (exclude.AddressFamily == AddressFamily.InterNetwork)
                    {
                        foreach (var net in includeList)
                        {
                            temp.AddRange(net.Subtract(exclude));
                        }
                        includeList = temp;
                    }
                    else if (exclude.AddressFamily == AddressFamily.InterNetworkV6)
                    {
                        foreach (var net in includeListV6)
                        {
                            temp.AddRange(net.Subtract(exclude));
                        }
                        includeListV6 = temp;
                    }
                }

                includeList = IPNetwork2.Supernet(includeList.ToArray()).ToList();
                includeListV6 = IPNetwork2.Supernet(includeListV6.ToArray()).ToList();

                tunInbound.settings.autoSystemRoutingTable = includeList.Select(x => x.ToString())
                    .Concat(includeListV6.Select(x => x.ToString())).ToList();
            }
            catch (Exception ex)
            {
                Logging.SaveLog(_tag, ex);
            }
        }

        for (var i = inbounds.Count - 1; i >= 0; i--)
        {
            if (inbounds[i] is JsonObject existing
                && (existing["protocol"]?.ToString() == "tun" || existing["tag"]?.ToString() == "tun"))
            {
                inbounds.RemoveAt(i);
            }
        }

        var tunNode = JsonUtils.SerializeToNode(tunInbound);
        if (tunNode is JsonObject tunObj)
        {
            inbounds.Add(tunObj);
        }

        // Apply TUN routing rules
        if (jsonObject["routing"] is not JsonObject routing)
        {
            routing = new JsonObject();
            jsonObject["routing"] = routing;
        }
        if (routing["rules"] is not JsonArray rules)
        {
            rules = [];
            routing["rules"] = rules;
        }

        var insertIndex = 0;
        var tunRules = JsonUtils.Deserialize<List<RulesItem4Ray>>(EmbedUtils.GetEmbedText(Global.V2raySampleTunRules));
        if (tunRules != null)
        {
            foreach (var rule in tunRules)
            {
                var ruleNode = JsonUtils.SerializeToNode(rule);
                if (ruleNode != null)
                {
                    rules.Insert(insertIndex++, ruleNode);
                }
            }
        }

        var dnsTag = jsonObject["dns"]?["tag"]?.ToString();
        if (string.IsNullOrEmpty(dnsTag))
        {
            dnsTag = Global.DnsOutboundTag;
        }

        var hasTunDnsRule = rules.Any(r => r is JsonObject ro &&
            ro["inboundTag"] is JsonArray arr && arr.Any(t => t?.ToString() == "tun") &&
            (TryGetJsonInt(ro["port"]) == 53 || ro["port"]?.ToString() == "53"));
        if (!hasTunDnsRule)
        {
            rules.Insert(insertIndex, new JsonObject
            {
                ["inboundTag"] = JsonUtils.SerializeToArray(["tun"]),
                ["port"] = "53",
                ["outboundTag"] = dnsTag
            });
        }
    }

    private static void EnsureV2rayOutbounds(JsonObject jsonObject)
    {
        if (jsonObject["outbounds"] is not JsonArray outbounds)
        {
            outbounds = [];
            jsonObject["outbounds"] = outbounds;
        }

        // 1. Ensure direct outbound exists with the exact Global.DirectTag tag
        var hasDirect = outbounds.Any(o => o is JsonObject obj && obj["tag"]?.ToString() == Global.DirectTag);
        if (!hasDirect)
        {
            outbounds.Add(new JsonObject
            {
                ["tag"] = Global.DirectTag,
                ["protocol"] = "freedom"
            });
        }

        // 2. Ensure block outbound exists with the exact Global.BlockTag tag
        var hasBlock = outbounds.Any(o => o is JsonObject obj && obj["tag"]?.ToString() == Global.BlockTag);
        if (!hasBlock)
        {
            outbounds.Add(new JsonObject
            {
                ["tag"] = Global.BlockTag,
                ["protocol"] = "blackhole"
            });
        }

        // 3. Ensure DNS outbounds exist
        // Note: in Xray, an outbound with protocol "dns" routes DNS queries to Xray's internal DNS module.
        // We ensure both Global.DnsOutboundTag ("dns") and "dns-out" exist if referenced or needed.
        var dnsTag = jsonObject["dns"]?["tag"]?.ToString();
        var tagsToEnsure = new List<string> { Global.DnsOutboundTag, "dns-out" };
        if (!string.IsNullOrEmpty(dnsTag) && !tagsToEnsure.Contains(dnsTag))
        {
            tagsToEnsure.Add(dnsTag);
        }

        foreach (var tag in tagsToEnsure)
        {
            var exists = outbounds.Any(o => o is JsonObject obj && obj["tag"]?.ToString() == tag);
            if (!exists)
            {
                outbounds.Add(new JsonObject
                {
                    ["tag"] = tag,
                    ["protocol"] = "dns"
                });
            }
        }
    }

    private void ModifyCustomSingboxConfig(JsonObject jsonObject)
    {
        var localPort = AppManager.Instance.GetLocalPort(EInboundProtocol.socks);
        var inboundConf = config.Inbound.FirstOrDefault();
        var allowLan = inboundConf?.AllowLANConn ?? false;
        var listenIp = allowLan ? "0.0.0.0" : Global.Loopback;

        if (jsonObject["inbounds"] is not JsonArray inbounds)
        {
            inbounds = [];
            jsonObject["inbounds"] = inbounds;
        }

        JsonObject? matchedInbound = null;
        foreach (var inb in inbounds)
        {
            if (inb is JsonObject obj
                && (TryGetJsonInt(obj["listen_port"]) == localPort || TryGetJsonInt(obj["port"]) == localPort))
            {
                matchedInbound = obj;
                break;
            }
        }

        if (matchedInbound != null)
        {
            matchedInbound["type"] = nameof(EInboundProtocol.mixed);
            matchedInbound["listen"] = listenIp;
            matchedInbound["sniff"] = inboundConf?.SniffingEnabled ?? true;
        }
        else
        {
            var newInbound = new JsonObject
            {
                ["type"] = nameof(EInboundProtocol.mixed),
                ["tag"] = GetUniqueInboundTag(inbounds, nameof(EInboundProtocol.socks)),
                ["listen"] = listenIp,
                ["listen_port"] = localPort,
                ["sniff"] = inboundConf?.SniffingEnabled ?? true
            };
            inbounds.Insert(0, newInbound);
        }

        EnsureSingboxOutbounds(jsonObject);

        if (context.IsTunEnabled)
        {
            ApplySingboxTun(jsonObject, inbounds, inboundConf);
        }

        ApplySingboxRouting(jsonObject);
        ApplySingboxExperimental(jsonObject);
    }

    private void ApplySingboxTun(JsonObject jsonObject, JsonArray inbounds, InItem? inboundConf)
    {
        for (var i = inbounds.Count - 1; i >= 0; i--)
        {
            if (inbounds[i] is JsonObject existing
                && (existing["type"]?.ToString() == "tun" || existing["tag"]?.ToString() == "tun"))
            {
                inbounds.RemoveAt(i);
            }
        }

        var tunInbound = CoreConfigSingboxService.BuildTunInbound(config, context);
        var tunNode = JsonUtils.SerializeToNode(tunInbound);
        if (tunNode != null)
        {
            inbounds.Add(tunNode);
        }

        if (jsonObject["route"] is not JsonObject route)
        {
            route = new JsonObject();
            jsonObject["route"] = route;
        }
        route["auto_detect_interface"] = true;

        if (route["rules"] is not JsonArray rules)
        {
            rules = [];
            route["rules"] = rules;
        }

        var insertIndex = 0;
        var tunRulesSample = EmbedUtils.GetEmbedText(Global.TunSingboxRulesFileName);
        if (tunRulesSample.IsNotEmpty())
        {
            var sampleRules = JsonUtils.ParseJson(tunRulesSample);
            if (sampleRules is JsonArray sampleArr)
            {
                foreach (var r in sampleArr)
                {
                    if (r != null)
                    {
                        rules.Insert(insertIndex++, JsonUtils.DeepCopy(r));
                    }
                }
            }
        }

        // Drop packets destined for the TUN interface's own addresses to prevent routing loops
        if (tunInbound.address?.Count > 0)
        {
            var tunSelfCidrs = tunInbound.address.Select(CoreConfigSingboxService.ToSingleAddressPrefix).ToList();
            rules.Insert(insertIndex++, new JsonObject
            {
                ["ip_cidr"] = JsonUtils.SerializeToArray(tunSelfCidrs),
                ["action"] = "reject",
                ["method"] = "drop"
            });
        }

        var disableDnsHijack = string.Equals(config.TunModeItem.DnsMode, "disabled", StringComparison.OrdinalIgnoreCase);
        var hasHijackDns = rules.Any(r => r is JsonObject ro && ro["action"]?.ToString() == "hijack-dns");
        if (!disableDnsHijack && !hasHijackDns)
        {
            if (inboundConf?.SniffingEnabled ?? true)
            {
                var hasSniff = rules.Any(r => r is JsonObject ro && ro["action"]?.ToString() == "sniff");
                if (!hasSniff)
                {
                    rules.Insert(insertIndex++, new JsonObject { ["action"] = "sniff" });
                }
                rules.Insert(insertIndex++, new JsonObject
                {
                    ["type"] = "logical",
                    ["mode"] = "or",
                    ["action"] = "hijack-dns",
                    ["rules"] = new JsonArray
                    {
                        new JsonObject { ["port"] = JsonUtils.SerializeIntArray([53]) },
                        new JsonObject { ["protocol"] = JsonUtils.SerializeToArray(["dns"]) }
                    }
                });
            }
            else
            {
                rules.Insert(insertIndex++, new JsonObject
                {
                    ["port"] = JsonUtils.SerializeIntArray([53]),
                    ["action"] = "hijack-dns"
                });
            }
        }
    }

    private void ApplySingboxExperimental(JsonObject jsonObject)
    {
        if (AppManager.Instance.StatePort2 <= 0)
        {
            return;
        }

        if (jsonObject["experimental"] is not JsonObject experimental)
        {
            experimental = new JsonObject();
            jsonObject["experimental"] = experimental;
        }
        if (experimental["clash_api"] is not JsonObject clashApi)
        {
            clashApi = new JsonObject();
            experimental["clash_api"] = clashApi;
        }
        clashApi["external_controller"] = $"{Global.Loopback}:{AppManager.Instance.StatePort2}";
    }

    private static void EnsureSingboxOutbounds(JsonObject jsonObject)
    {
        if (jsonObject["outbounds"] is not JsonArray outbounds)
        {
            outbounds = [];
            jsonObject["outbounds"] = outbounds;
        }

        var hasDirect = outbounds.Any(o => o is JsonObject obj && obj["tag"]?.ToString() == Global.DirectTag);
        if (!hasDirect)
        {
            outbounds.Add(new JsonObject
            {
                ["tag"] = Global.DirectTag,
                ["type"] = "direct"
            });
        }

        // Only ensure legacy "block"/"dns"/"dns-out" outbounds when existing custom rules reference them
        var referencedOutbounds = new HashSet<string>(StringComparer.Ordinal);
        if (jsonObject["route"]?["rules"] is JsonArray routeRules)
        {
            foreach (var r in routeRules)
            {
                var outTag = (r as JsonObject)?["outbound"]?.ToString();
                if (!string.IsNullOrEmpty(outTag))
                {
                    referencedOutbounds.Add(outTag);
                }
            }
        }

        if (referencedOutbounds.Contains(Global.BlockTag)
            && !outbounds.Any(o => o is JsonObject obj && obj["tag"]?.ToString() == Global.BlockTag))
        {
            outbounds.Add(new JsonObject
            {
                ["tag"] = Global.BlockTag,
                ["type"] = "block"
            });
        }

        foreach (var dnsTag in new[] { "dns-out", Global.DnsOutboundTag })
        {
            if (referencedOutbounds.Contains(dnsTag)
                && !outbounds.Any(o => o is JsonObject obj && obj["tag"]?.ToString() == dnsTag))
            {
                outbounds.Add(new JsonObject
                {
                    ["tag"] = dnsTag,
                    ["type"] = "dns"
                });
            }
        }
    }

    private string ResolveCustomRoutingOutboundTag(JsonObject jsonObject, string? rawOutboundTag, string defaultProxyTag, bool isSingbox)
    {
        if (string.IsNullOrWhiteSpace(rawOutboundTag))
        {
            return defaultProxyTag;
        }

        if (string.Equals(rawOutboundTag, Global.DirectTag, StringComparison.OrdinalIgnoreCase))
        {
            return Global.DirectTag;
        }
        if (string.Equals(rawOutboundTag, Global.BlockTag, StringComparison.OrdinalIgnoreCase))
        {
            return Global.BlockTag;
        }
        if (string.Equals(rawOutboundTag, Global.ProxyTag, StringComparison.OrdinalIgnoreCase))
        {
            return defaultProxyTag;
        }

        if (jsonObject["outbounds"] is JsonArray existingOutbounds
            && existingOutbounds.Any(o => o is JsonObject obj && obj["tag"]?.ToString() == rawOutboundTag))
        {
            return rawOutboundTag;
        }

        if (isSingbox && jsonObject["endpoints"] is JsonArray endpoints
            && endpoints.Any(e => e is JsonObject obj && obj["tag"]?.ToString() == rawOutboundTag))
        {
            return rawOutboundTag;
        }

        var mappedNode = context?.AllProxiesMap?.GetValueOrDefault($"remark:{rawOutboundTag}");
        if (mappedNode != null && context != null)
        {
            var resolvedTag = $"{mappedNode.IndexId}-{Global.ProxyTag}-{mappedNode.Remarks}";
            if (jsonObject["outbounds"] is not JsonArray outbounds)
            {
                outbounds = [];
                jsonObject["outbounds"] = outbounds;
            }

            var alreadyAdded = outbounds.Any(o => o is JsonObject obj
                && obj["tag"]?.ToString()?.StartsWith(resolvedTag) == true);
            if (!alreadyAdded)
            {
                if (mappedNode.ConfigType == EConfigType.Custom)
                {
                    var rawCustomOutbounds = ExtractCustomOutboundsAsJson(mappedNode, resolvedTag, isSingbox);
                    foreach (var ob in rawCustomOutbounds)
                    {
                        outbounds.Add(ob);
                    }
                    if (rawCustomOutbounds.Count > 0)
                    {
                        return resolvedTag;
                    }
                }
                else if (isSingbox && (Global.SingboxSupportConfigType.Contains(mappedNode.ConfigType)
                    || mappedNode.ConfigType.IsGroupType()
                    || mappedNode.ConfigType is EConfigType.Outbound))
                {
                    var built = new CoreConfigSingboxService(context with { Node = mappedNode }).BuildAllProxyOutbounds(resolvedTag);
                    foreach (var ob in built)
                    {
                        var serialized = ob switch
                        {
                            Outbound4Sbox s => JsonUtils.SerializeToNode(s),
                            Endpoints4Sbox ep => JsonUtils.SerializeToNode(ep),
                            _ => null
                        };
                        if (serialized != null)
                        {
                            if (ob is Endpoints4Sbox)
                            {
                                if (jsonObject["endpoints"] is not JsonArray eps)
                                {
                                    eps = [];
                                    jsonObject["endpoints"] = eps;
                                }
                                eps.Add(serialized);
                            }
                            else
                            {
                                outbounds.Add(serialized);
                            }
                        }
                    }
                    if (built.Count > 0)
                    {
                        return resolvedTag;
                    }
                }
                else if (!isSingbox && (Global.XraySupportConfigType.Contains(mappedNode.ConfigType)
                    || mappedNode.ConfigType.IsGroupType()
                    || mappedNode.ConfigType is EConfigType.Outbound))
                {
                    var built = new CoreConfigV2rayService(context with { Node = mappedNode }).BuildAllProxyOutbounds(resolvedTag);
                    foreach (var ob in built)
                    {
                        var serialized = JsonUtils.SerializeToNode(ob);
                        if (serialized != null)
                        {
                            outbounds.Add(serialized);
                        }
                    }
                    if (built.Count > 0)
                    {
                        return resolvedTag;
                    }
                }
            }
            else
            {
                return resolvedTag;
            }
        }

        return defaultProxyTag;
    }

    private void ApplyV2rayRouting(JsonObject jsonObject)
    {
        var routingItem = context?.RoutingItem;
        if (routingItem == null || string.IsNullOrEmpty(routingItem.RuleSet))
        {
            return;
        }

        if (jsonObject["routing"] is not JsonObject routing)
        {
            routing = new JsonObject();
            jsonObject["routing"] = routing;
        }

        var domainStrategy = routingItem.DomainStrategy.NullIfEmpty() ?? config.RoutingBasicItem.DomainStrategy;
        if (!string.IsNullOrEmpty(domainStrategy))
        {
            routing["domainStrategy"] = domainStrategy;
        }
        if (routing["domainMatcher"] == null)
        {
            routing["domainMatcher"] = "hybrid";
        }

        if (routing["rules"] is not JsonArray rules)
        {
            rules = [];
            routing["rules"] = rules;
        }

        var userRules = JsonUtils.Deserialize<List<RulesItem>>(routingItem.RuleSet);
        if (userRules == null || userRules.Count == 0)
        {
            return;
        }

        var proxyTag = GetProxyOutboundTag(jsonObject);
        var newRuleNodes = new List<JsonObject>();
        var directDomains = new List<string>();

        foreach (var item in userRules)
        {
            if (!item.Enabled || item.RuleType == ERuleType.DNS)
            {
                continue;
            }

            var targetTag = ResolveCustomRoutingOutboundTag(jsonObject, item.OutboundTag, proxyTag, isSingbox: false);
            var hasDomainIp = false;

            if (item.Domain?.Count > 0)
            {
                var validDomains = new List<string>();
                foreach (var rawDomain in item.Domain)
                {
                    if (rawDomain.StartsWith('#')) continue;
                    var d = rawDomain.Replace(Global.RoutingRuleComma, ",");
                    validDomains.Add(d);
                    if (targetTag == Global.DirectTag)
                    {
                        directDomains.Add(d);
                    }
                }
                if (validDomains.Count > 0)
                {
                    var r = new JsonObject
                    {
                        ["type"] = "field",
                        ["outboundTag"] = targetTag,
                        ["domain"] = JsonUtils.SerializeToArray(validDomains)
                    };
                    AddV2rayRuleConditions(r, item);
                    newRuleNodes.Add(r);
                    hasDomainIp = true;
                }
            }

            if (item.Ip?.Count > 0)
            {
                var validIps = new List<string>();
                foreach (var ip in item.Ip)
                {
                    validIps.Add(ip);
                }
                if (validIps.Count > 0)
                {
                    var r = new JsonObject
                    {
                        ["type"] = "field",
                        ["outboundTag"] = targetTag,
                        ["ip"] = JsonUtils.SerializeToArray(validIps)
                    };
                    AddV2rayRuleConditions(r, item);
                    newRuleNodes.Add(r);
                    hasDomainIp = true;
                }
            }

            if (item.Process?.Count > 0)
            {
                var validProcs = new List<string>();
                foreach (var p in item.Process)
                {
                    validProcs.Add(p);
                }
                if (validProcs.Count > 0)
                {
                    var r = new JsonObject
                    {
                        ["type"] = "field",
                        ["outboundTag"] = targetTag,
                        ["process"] = JsonUtils.SerializeToArray(validProcs)
                    };
                    AddV2rayRuleConditions(r, item);
                    newRuleNodes.Add(r);
                    hasDomainIp = true;
                }
            }

            if (!hasDomainIp)
            {
                var r = new JsonObject
                {
                    ["type"] = "field",
                    ["outboundTag"] = targetTag
                };
                AddV2rayRuleConditions(r, item);
                if (r.Count > 2)
                {
                    newRuleNodes.Add(r);
                }
            }
        }

        var insertIndex = 0;
        while (insertIndex < rules.Count)
        {
            if (rules[insertIndex] is JsonObject ro)
            {
                var isTunRule = ro["inboundTag"] is JsonArray arr && arr.Any(t => t?.ToString() is "tun" or "direct-dns");
                var isDnsRule = TryGetJsonInt(ro["port"]) == 53 || ro["port"]?.ToString() == "53";
                if (isTunRule || isDnsRule)
                {
                    insertIndex++;
                    continue;
                }
            }
            break;
        }

        foreach (var r in newRuleNodes)
        {
            rules.Insert(insertIndex++, r);
        }

        ApplyV2rayDirectDns(jsonObject, rules, directDomains);
    }

    private static void ApplyV2rayDirectDns(JsonObject jsonObject, JsonArray rules, List<string> directDomains)
    {
        if (directDomains.Count == 0) return;

        if (jsonObject["dns"] is not JsonObject dns)
        {
            dns = new JsonObject();
            jsonObject["dns"] = dns;
        }
        if (dns["servers"] is not JsonArray servers)
        {
            servers = [];
            dns["servers"] = servers;
        }

        var hasScopedDirectDns = servers.Any(s =>
            s is JsonObject so && (so["tag"]?.ToString() == "direct-dns"
            || (so["address"]?.ToString() == "localhost" && so["domains"] is JsonArray arr && arr.Count > 0)));

        if (!hasScopedDirectDns)
        {
            var directDnsServer = new JsonObject
            {
                ["address"] = "localhost",
                ["domains"] = JsonUtils.SerializeToArray(directDomains),
                ["tag"] = "direct-dns"
            };
            servers.Insert(0, directDnsServer);

            var hasDirectDnsRule = rules.Any(r => r is JsonObject ro &&
                ro["inboundTag"] is JsonArray arr && arr.Any(t => t?.ToString() == "direct-dns"));
            if (!hasDirectDnsRule)
            {
                rules.Insert(0, new JsonObject
                {
                    ["type"] = "field",
                    ["inboundTag"] = JsonUtils.SerializeToArray(["direct-dns"]),
                    ["outboundTag"] = Global.DirectTag
                });
            }
        }
    }

    private static void AddV2rayRuleConditions(JsonObject r, RulesItem item)
    {
        if (!string.IsNullOrEmpty(item.Port))
        {
            r["port"] = item.Port;
        }
        if (!string.IsNullOrEmpty(item.Network))
        {
            r["network"] = item.Network;
        }
        if (item.Protocol?.Count > 0)
        {
            r["protocol"] = JsonUtils.SerializeToArray(item.Protocol);
        }
        if (item.InboundTag?.Count > 0)
        {
            r["inboundTag"] = JsonUtils.SerializeToArray(item.InboundTag);
        }
    }

    private void ApplySingboxRouting(JsonObject jsonObject)
    {
        var routingItem = context?.RoutingItem;
        if (routingItem == null || string.IsNullOrEmpty(routingItem.RuleSet))
        {
            return;
        }

        if (jsonObject["route"] is not JsonObject route)
        {
            route = new JsonObject();
            jsonObject["route"] = route;
        }

        if (route["rules"] is not JsonArray rules)
        {
            rules = [];
            route["rules"] = rules;
        }

        var userRules = JsonUtils.Deserialize<List<RulesItem>>(routingItem.RuleSet);
        if (userRules == null || userRules.Count == 0)
        {
            return;
        }

        var proxyTag = GetProxyOutboundTag(jsonObject);
        if (route["final"] == null)
        {
            route["final"] = proxyTag;
        }

        var builtRules = new List<Rule4Sbox>();
        foreach (var item in userRules)
        {
            if (!item.Enabled || item.RuleType == ERuleType.DNS)
            {
                continue;
            }

            var targetOutbound = ResolveCustomRoutingOutboundTag(jsonObject, item.OutboundTag, proxyTag, isSingbox: true);
            builtRules.AddRange(CoreConfigSingboxService.BuildRoutingUserRules(item, targetOutbound));
        }

        var referencedRuleSets = new List<string>();
        CoreConfigSingboxService.ConvertRuleListGeo2Ruleset(builtRules, referencedRuleSets);

        if (referencedRuleSets.Count > 0 && context != null)
        {
            var (resolvedRuleSets, containRemote) = CoreConfigSingboxService.BuildRulesets(config, context, referencedRuleSets);
            if (route["rule_set"] is not JsonArray existingRuleSets)
            {
                existingRuleSets = [];
                route["rule_set"] = existingRuleSets;
            }
            var existingTags = new HashSet<string>(
                existingRuleSets.OfType<JsonObject>().Select(rs => rs["tag"]?.ToString()).Where(t => !string.IsNullOrEmpty(t))!,
                StringComparer.Ordinal);
            foreach (var rs in resolvedRuleSets)
            {
                if (!string.IsNullOrEmpty(rs.tag) && existingTags.Add(rs.tag))
                {
                    var rsNode = JsonUtils.SerializeToNode(rs);
                    if (rsNode != null)
                    {
                        existingRuleSets.Add(rsNode);
                    }
                }
            }

            if (containRemote)
            {
                if (jsonObject["http_clients"] is not JsonArray httpClients)
                {
                    httpClients = [];
                    jsonObject["http_clients"] = httpClients;
                }
                var hasSrsClient = httpClients.Any(c => c is JsonObject obj
                    && obj["tag"]?.ToString() == Global.SingboxSrsDownloadHttpClientTag);
                if (!hasSrsClient)
                {
                    httpClients.Add(new JsonObject
                    {
                        ["tag"] = Global.SingboxSrsDownloadHttpClientTag,
                        ["detour"] = proxyTag
                    });
                }
            }
        }

        var insertIndex = 0;
        while (insertIndex < rules.Count && rules[insertIndex] is JsonObject ro)
        {
            var action = ro["action"]?.ToString();
            var isHijackOrSniff = action is "sniff" or "hijack-dns" or "route-options";
            var isTunLoopOrMulticast = action == "reject"
                && (ro["method"]?.ToString() == "drop" || ro["port"] != null || ro["ip_cidr"] != null)
                && ro["domain"] == null && ro["domain_suffix"] == null && ro["rule_set"] == null && ro["geosite"] == null;
            var isLegacyDnsRule = ro["outbound"]?.ToString() is "dns" or "dns-out";
            if (isHijackOrSniff || isTunLoopOrMulticast || isLegacyDnsRule)
            {
                insertIndex++;
                continue;
            }
            break;
        }

        foreach (var rule in builtRules)
        {
            var ruleNode = JsonUtils.SerializeToNode(rule);
            if (ruleNode != null)
            {
                rules.Insert(insertIndex++, ruleNode);
            }
        }
    }

    public static string GetProxyOutboundTag(JsonObject jsonObject)
    {
        if (jsonObject["outbounds"] is JsonArray outbounds)
        {
            foreach (var o in outbounds)
            {
                if (o is JsonObject obj && obj["tag"]?.ToString() == Global.ProxyTag)
                {
                    return Global.ProxyTag;
                }
            }

            var nonProxyProtocols = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
            {
                "freedom", "blackhole", "dns", "direct", "block"
            };
            var nonProxyTags = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
            {
                Global.DirectTag, Global.BlockTag, Global.DnsOutboundTag, "dns-out"
            };
            foreach (var o in outbounds)
            {
                if (o is JsonObject obj)
                {
                    var proto = obj["protocol"]?.ToString() ?? obj["type"]?.ToString();
                    var tag = obj["tag"]?.ToString();
                    if (!string.IsNullOrEmpty(tag) && !nonProxyTags.Contains(tag)
                        && (string.IsNullOrEmpty(proto) || !nonProxyProtocols.Contains(proto)))
                    {
                        return tag;
                    }
                }
            }

            if (outbounds.Count > 0 && outbounds[0] is JsonObject firstObj)
            {
                var tag = firstObj["tag"]?.ToString();
                if (!string.IsNullOrEmpty(tag)) return tag;
            }
        }
        if (jsonObject["endpoints"] is JsonArray endpoints)
        {
            foreach (var ep in endpoints)
            {
                if (ep is JsonObject epObj)
                {
                    var tag = epObj["tag"]?.ToString();
                    if (!string.IsNullOrEmpty(tag)) return tag;
                }
            }
        }
        return Global.ProxyTag;
    }

    private static readonly System.Collections.Concurrent.ConcurrentDictionary<string, (DateTime lastWrite, CustomServerInfo info)> _customInfoCache = new();
    private const int MaxCustomInfoCacheEntries = 512;

    public static (string ConfigTypeVal, string Address, int Port, string Network, string StreamSecurity, bool HasEndpoint) GetProfileDisplayInfo(
        EConfigType configType, string? address, int port, string? network, string? streamSecurity)
    {
        var safeAddress = address ?? string.Empty;
        var safeNetwork = network ?? string.Empty;
        var safeSecurity = streamSecurity ?? string.Empty;

        if (configType is not (EConfigType.Custom or EConfigType.Outbound))
        {
            return (configType.ToString(), safeAddress, port, safeNetwork, safeSecurity, false);
        }

        var info = ExtractCustomServerInfo(address);
        if (!info.IsJson)
        {
            return (configType.ToString(), safeAddress, port, safeNetwork, safeSecurity, false);
        }

        var configTypeVal = $"{info.Protocol} (C)";
        var displayAddress = info.Address != "0.0.0.0"
            ? $"{info.Address}, JSON"
            : safeAddress;
        var displayPort = info.Port > 0 ? info.Port : port;
        var displayNetwork = !string.IsNullOrEmpty(info.Network) ? info.Network : safeNetwork;
        var displaySecurity = !string.IsNullOrEmpty(info.StreamSecurity) ? info.StreamSecurity : safeSecurity;

        return (configTypeVal, displayAddress, displayPort, displayNetwork, displaySecurity, info.HasEndpoint);
    }

    public static void InvalidateCustomInfoCache(string? addressOrPath = null)
    {
        if (string.IsNullOrEmpty(addressOrPath))
        {
            _customInfoCache.Clear();
            return;
        }

        _customInfoCache.TryRemove(addressOrPath, out _);
        _customInfoCache.TryRemove(Utils.GetConfigPath(addressOrPath), out _);
    }

    public static CustomServerInfo ExtractCustomServerInfo(string? addressOrPath)
    {
        if (string.IsNullOrEmpty(addressOrPath))
        {
            return new CustomServerInfo();
        }

        var fileName = addressOrPath;
        if (!File.Exists(fileName))
        {
            fileName = Utils.GetConfigPath(fileName);
        }
        if (!File.Exists(fileName))
        {
            return new CustomServerInfo();
        }

        try
        {
            var lastWrite = File.GetLastWriteTimeUtc(fileName);
            if (_customInfoCache.TryGetValue(fileName, out var cached) && cached.lastWrite == lastWrite)
            {
                return cached.info;
            }

            var content = File.ReadAllText(fileName);
            var trimmed = content.TrimStart();
            CustomServerInfo info;
            if ((trimmed.StartsWith('{') || trimmed.StartsWith('/')) && JsonUtils.ParseJson(content) is JsonObject jsonObject)
            {
                info = ExtractCustomServerInfo(jsonObject);
                info.IsJson = true;
            }
            else
            {
                info = new CustomServerInfo { IsJson = false };
            }

            if (_customInfoCache.Count >= MaxCustomInfoCacheEntries)
            {
                _customInfoCache.Clear();
            }
            _customInfoCache[fileName] = (lastWrite, info);
            return info;
        }
        catch (Exception ex)
        {
            Logging.SaveLog(_tag, ex);
        }

        return new CustomServerInfo();
    }

    private static int TryGetJsonInt(JsonNode? node, int defaultValue = 0)
    {
        if (node is not JsonValue val)
        {
            return defaultValue;
        }
        if (val.TryGetValue<int>(out var intVal))
        {
            return intVal;
        }
        if (val.TryGetValue<long>(out var longVal) && longVal is >= int.MinValue and <= int.MaxValue)
        {
            return (int)longVal;
        }
        if (val.TryGetValue<string>(out var strVal) && int.TryParse(strVal?.Trim(), out var parsed))
        {
            return parsed;
        }
        return defaultValue;
    }

    private static bool TryGetJsonBool(JsonNode? node)
    {
        if (node is not JsonValue val)
        {
            return false;
        }
        if (val.TryGetValue<bool>(out var boolVal))
        {
            return boolVal;
        }
        if (val.TryGetValue<string>(out var strVal) && bool.TryParse(strVal?.Trim(), out var parsed))
        {
            return parsed;
        }
        return false;
    }

    private static bool TryParseHostPort(string? endpoint, out string host, out int port)
    {
        host = string.Empty;
        port = 0;
        if (string.IsNullOrWhiteSpace(endpoint))
        {
            return false;
        }

        var trimmed = endpoint.Trim();
        int colonIndex;
        if (trimmed.StartsWith('['))
        {
            var closeBracket = trimmed.IndexOf(']');
            if (closeBracket <= 1 || closeBracket + 1 >= trimmed.Length || trimmed[closeBracket + 1] != ':')
            {
                return false;
            }
            host = trimmed[1..closeBracket].Trim();
            colonIndex = closeBracket + 1;
        }
        else
        {
            var firstColon = trimmed.IndexOf(':');
            var lastColon = trimmed.LastIndexOf(':');
            if (firstColon <= 0 || firstColon != lastColon || lastColon == trimmed.Length - 1)
            {
                return false;
            }
            host = trimmed[..lastColon].Trim();
            colonIndex = lastColon;
        }

        if (!int.TryParse(trimmed[(colonIndex + 1)..], out port) || port <= 0)
        {
            return false;
        }

        return !string.IsNullOrEmpty(host);
    }

    private static readonly HashSet<string> _nonConcreteProxyProtocols = new(StringComparer.OrdinalIgnoreCase)
    {
        "freedom", "blackhole", "dns", "direct", "block", "selector", "urltest"
    };

    private static JsonObject? SelectPrimaryOutboundObject(JsonObject jsonObject)
    {
        JsonObject? selectorCandidate = null;
        if (jsonObject["outbounds"] is JsonArray outbounds)
        {
            var byTag = new Dictionary<string, JsonObject>(StringComparer.OrdinalIgnoreCase);
            foreach (var o in outbounds)
            {
                if (o is JsonObject obj)
                {
                    var t = obj["tag"]?.ToString();
                    if (!string.IsNullOrEmpty(t))
                    {
                        byTag.TryAdd(t, obj);
                    }
                }
            }

            foreach (var o in outbounds)
            {
                if (o is not JsonObject obj) continue;
                var tag = obj["tag"]?.ToString();
                var proto = obj["protocol"]?.ToString() ?? obj["type"]?.ToString();
                if (tag == Global.ProxyTag)
                {
                    if (string.IsNullOrEmpty(proto) || !_nonConcreteProxyProtocols.Contains(proto))
                    {
                        return obj;
                    }
                    selectorCandidate ??= obj;
                    if (obj["outbounds"] is JsonArray groupRefs)
                    {
                        foreach (var r in groupRefs)
                        {
                            var refTag = r?.ToString();
                            if (!string.IsNullOrEmpty(refTag)
                                && byTag.TryGetValue(refTag, out var refObj))
                            {
                                var refProto = refObj["protocol"]?.ToString() ?? refObj["type"]?.ToString();
                                if (string.IsNullOrEmpty(refProto) || !_nonConcreteProxyProtocols.Contains(refProto))
                                {
                                    return refObj;
                                }
                            }
                        }
                    }
                }
            }

            foreach (var o in outbounds)
            {
                if (o is not JsonObject obj) continue;
                var proto = obj["protocol"]?.ToString() ?? obj["type"]?.ToString();
                if (!string.IsNullOrEmpty(proto) && !_nonConcreteProxyProtocols.Contains(proto))
                {
                    return obj;
                }
            }

            if (jsonObject["endpoints"] is JsonArray endpoints)
            {
                foreach (var ep in endpoints)
                {
                    if (ep is JsonObject epObj)
                    {
                        return epObj;
                    }
                }
            }

            return selectorCandidate ?? outbounds.FirstOrDefault(o => o is JsonObject) as JsonObject;
        }

        if (jsonObject["endpoints"] is JsonArray topEndpoints)
        {
            foreach (var ep in topEndpoints)
            {
                if (ep is JsonObject epObj)
                {
                    return epObj;
                }
            }
        }

        if (jsonObject["protocol"] != null || jsonObject["type"] != null || jsonObject["server"] != null || jsonObject["settings"] != null)
        {
            return jsonObject;
        }

        return null;
    }

    public static CustomServerInfo ExtractCustomServerInfo(JsonObject jsonObject)
    {
        var info = new CustomServerInfo { IsJson = true };
        var candidate = SelectPrimaryOutboundObject(jsonObject);
        if (candidate == null)
        {
            return info;
        }

        // Protocol
        var rawProto = candidate["protocol"]?.ToString() ?? candidate["type"]?.ToString();
        info.Protocol = FormatProtocolName(rawProto);

        // Network
        var net = candidate["streamSettings"]?["network"]?.ToString()
            ?? candidate["transport"]?["type"]?.ToString()
            ?? candidate["network"]?.ToString();
        if (!string.IsNullOrEmpty(net))
        {
            info.Network = net;
        }

        // StreamSecurity
        var sec = candidate["streamSettings"]?["security"]?.ToString();
        if (string.IsNullOrEmpty(sec))
        {
            if (candidate["tls"] is JsonObject tls)
            {
                var reality = TryGetJsonBool(tls["reality"]?["enabled"]);
                var tlsEnabled = TryGetJsonBool(tls["enabled"]);
                if (reality) sec = "reality";
                else if (tlsEnabled) sec = "tls";
            }
        }
        if (!string.IsNullOrEmpty(sec))
        {
            info.StreamSecurity = sec;
        }

        // 1. sing-box style: server & server_port
        var sbServer = candidate["server"]?.ToString();
        var sbPort = TryGetJsonInt(candidate["server_port"]);
        if (!string.IsNullOrEmpty(sbServer) && sbPort > 0)
        {
            info.Address = sbServer;
            info.Port = sbPort;
            return info;
        }

        // 1b. sing-box endpoints / wireguard peers
        if (candidate["peers"] is JsonArray topPeers && topPeers.Count > 0 && topPeers[0] is JsonObject topPeer)
        {
            var peerAddr = topPeer["address"]?.ToString();
            var peerPort = TryGetJsonInt(topPeer["port"]);
            if (!string.IsNullOrEmpty(peerAddr) && peerPort > 0)
            {
                info.Address = peerAddr;
                info.Port = peerPort;
                return info;
            }
            if (TryParseHostPort(topPeer["endpoint"]?.ToString(), out var epHost, out var epPort))
            {
                info.Address = epHost;
                info.Port = epPort;
                return info;
            }
        }

        // 2. Xray style: settings
        if (candidate["settings"] is JsonObject settings)
        {
            if (settings["vnext"] is JsonArray vnext && vnext.Count > 0 && vnext[0] is JsonObject vn)
            {
                var addr = vn["address"]?.ToString();
                var port = TryGetJsonInt(vn["port"]);
                if (!string.IsNullOrEmpty(addr) && port > 0)
                {
                    info.Address = addr;
                    info.Port = port;
                    return info;
                }
            }

            if (settings["servers"] is JsonArray servers && servers.Count > 0 && servers[0] is JsonObject srv)
            {
                var addr = srv["address"]?.ToString() ?? srv["server"]?.ToString();
                var port = TryGetJsonInt(srv["port"]);
                if (!string.IsNullOrEmpty(addr) && port > 0)
                {
                    info.Address = addr;
                    info.Port = port;
                    return info;
                }
            }

            if (settings["peers"] is JsonArray peers && peers.Count > 0 && peers[0] is JsonObject peer)
            {
                if (TryParseHostPort(peer["endpoint"]?.ToString(), out var epHost, out var epPort))
                {
                    info.Address = epHost;
                    info.Port = epPort;
                    return info;
                }
                var pAddr = peer["address"]?.ToString();
                var pPort = TryGetJsonInt(peer["port"]);
                if (!string.IsNullOrEmpty(pAddr) && pPort > 0)
                {
                    info.Address = pAddr;
                    info.Port = pPort;
                    return info;
                }
            }

            var setServer = settings["address"]?.ToString() ?? settings["server"]?.ToString();
            var setPort = TryGetJsonInt(settings["port"]);
            if (!string.IsNullOrEmpty(setServer) && setPort > 0)
            {
                info.Address = setServer;
                info.Port = setPort;
                return info;
            }
        }

        var directAddr = candidate["address"]?.ToString();
        var directPort = TryGetJsonInt(candidate["port"]);
        if (!string.IsNullOrEmpty(directAddr) && directPort > 0)
        {
            info.Address = directAddr;
            info.Port = directPort;
            return info;
        }

        return info;
    }

    public static string FormatProtocolName(string? rawProto)
    {
        if (string.IsNullOrWhiteSpace(rawProto))
        {
            return "Custom";
        }

        var trimmed = rawProto.Trim();
        return trimmed.ToLowerInvariant() switch
        {
            "vless" => "VLESS",
            "vmess" => "VMess",
            "trojan" => "Trojan",
            "shadowsocks" or "ss" => "Shadowsocks",
            "shadowsocksr" or "ssr" => "ShadowsocksR",
            "hysteria" => "Hysteria",
            "hysteria2" or "hy2" => "Hysteria2",
            "tuic" => "TUIC",
            "wireguard" => "WireGuard",
            "socks" => "SOCKS",
            "http" => "HTTP",
            "anytls" => "Anytls",
            "naive" or "naiveproxy" => "Naive",
            _ => char.ToUpperInvariant(trimmed[0]) + (trimmed.Length > 1 ? trimmed[1..] : "")
        };
    }

    public static (string? address, int port) ExtractServerAddressAndPort(ProfileItem node)
    {
        if (node == null || string.IsNullOrEmpty(node.Address))
        {
            return (null, 0);
        }
        var info = ExtractCustomServerInfo(node.Address);
        return (info.HasEndpoint ? info.Address : null, info.HasEndpoint ? info.Port : 0);
    }

    public static (string? address, int port) ExtractServerAddressAndPort(JsonObject jsonObject)
    {
        var info = ExtractCustomServerInfo(jsonObject);
        return (info.HasEndpoint ? info.Address : null, info.HasEndpoint ? info.Port : 0);
    }

    private static List<JsonObject> ExtractCustomOutboundsAsJson(ProfileItem node, string tag, bool isSingbox)
    {
        var list = ExtractCustomOutboundsWithKind(node, tag, isSingbox);
        return list.Select(x => x.Obj).ToList();
    }

    private static List<(JsonObject Obj, bool IsEndpoint)> ExtractCustomOutboundsWithKind(ProfileItem node, string tag, bool isSingbox)
    {
        var result = new List<(JsonObject, bool)>();
        try
        {
            var fileName = node.Address;
            if (string.IsNullOrEmpty(fileName))
            {
                return result;
            }
            if (!File.Exists(fileName))
            {
                fileName = Utils.GetConfigPath(fileName);
            }
            if (!File.Exists(fileName))
            {
                return result;
            }

            var content = File.ReadAllText(fileName);
            var jsonNode = JsonUtils.ParseJson(content);
            if (jsonNode is not JsonObject jsonObject)
            {
                return result;
            }

            var candidate = SelectPrimaryOutboundObject(jsonObject);
            if (candidate == null)
            {
                return result;
            }

            var candidateProto = candidate["protocol"]?.ToString() ?? candidate["type"]?.ToString();
            if (!string.IsNullOrEmpty(candidateProto) && _nonConcreteProxyProtocols.Contains(candidateProto))
            {
                return result;
            }

            var isCandidateEndpoint = jsonObject["endpoints"] is JsonArray epArr
                && epArr.Any(e => ReferenceEquals(e, candidate));

            var clone = JsonUtils.DeepCopy(candidate);
            clone["tag"] = tag;
            result.Add((clone, isCandidateEndpoint));

            // Follow internal detour / dialerProxy chain within the same custom config if present
            var visited = new HashSet<string>(StringComparer.Ordinal) { candidate["tag"]?.ToString() ?? string.Empty };
            var currentObj = clone;
            for (var depth = 0; depth < 8; depth++)
            {
                var nextTag = isSingbox
                    ? currentObj["detour"]?.ToString()
                    : currentObj["streamSettings"]?["sockopt"]?["dialerProxy"]?.ToString();

                if (string.IsNullOrEmpty(nextTag) || !visited.Add(nextTag)
                    || nextTag == Global.DirectTag || nextTag == Global.BlockTag)
                {
                    break;
                }

                JsonObject? depObj = null;
                var depIsEndpoint = false;
                if (jsonObject["outbounds"] is JsonArray outs)
                {
                    depObj = outs.OfType<JsonObject>().FirstOrDefault(o => o["tag"]?.ToString() == nextTag);
                }
                if (depObj == null && isSingbox && jsonObject["endpoints"] is JsonArray eps)
                {
                    depObj = eps.OfType<JsonObject>().FirstOrDefault(o => o["tag"]?.ToString() == nextTag);
                    depIsEndpoint = depObj != null;
                }
                if (depObj == null)
                {
                    // Drop dangling internal detour/dialerProxy that has no target outbound in extracted set
                    if (isSingbox)
                    {
                        currentObj.Remove("detour");
                    }
                    else if (currentObj["streamSettings"]?["sockopt"] is JsonObject sockopt)
                    {
                        sockopt.Remove("dialerProxy");
                    }
                    break;
                }

                var scopedDepTag = $"{tag}-chain-{depth + 1}";
                var depClone = JsonUtils.DeepCopy(depObj);
                depClone["tag"] = scopedDepTag;

                if (isSingbox)
                {
                    currentObj["detour"] = scopedDepTag;
                }
                else
                {
                    currentObj["streamSettings"] ??= new JsonObject();
                    currentObj["streamSettings"]!["sockopt"] ??= new JsonObject();
                    currentObj["streamSettings"]!["sockopt"]!["dialerProxy"] = scopedDepTag;
                }

                result.Add((depClone, depIsEndpoint));
                currentObj = depClone;
            }
        }
        catch (Exception ex)
        {
            Logging.SaveLog(_tag, ex);
        }
        return result;
    }

    public static List<Outbounds4Ray> ExtractCustomV2rayOutbounds(ProfileItem node, string tag, CoreConfigContext? targetContext = null)
    {
        var result = new List<Outbounds4Ray>();
        var extracted = ExtractCustomOutboundsWithKind(node, tag, isSingbox: false);
        foreach (var (obj, _) in extracted)
        {
            var outboundTag = obj["tag"]?.ToString() ?? tag;
            var rawJson = obj.ToJsonString();
            var outboundRay = JsonUtils.Deserialize<Outbounds4Ray>(rawJson) ?? new Outbounds4Ray();
            outboundRay.tag = outboundTag;
            if (string.IsNullOrEmpty(outboundRay.protocol))
            {
                outboundRay.protocol = obj["protocol"]?.ToString() ?? "vless";
            }

            if (targetContext != null)
            {
                var dialerProxy = obj["streamSettings"]?["sockopt"]?["dialerProxy"]?.ToString();
                if (!string.IsNullOrEmpty(dialerProxy))
                {
                    outboundRay.streamSettings ??= new StreamSettings4Ray();
                    outboundRay.streamSettings.sockopt ??= new Sockopt4Ray();
                    outboundRay.streamSettings.sockopt.dialerProxy = dialerProxy;
                }

                var key = $"custom:{node.IndexId}:{outboundTag}";
                targetContext.CustomOutboundContent[key] = rawJson;
                targetContext.CustomOutboundMap[outboundRay] = key;
            }

            result.Add(outboundRay);
        }
        return result;
    }

    public static List<BaseServer4Sbox> ExtractCustomSingboxOutbounds(ProfileItem node, string tag, CoreConfigContext? targetContext = null)
    {
        var result = new List<BaseServer4Sbox>();
        var extracted = ExtractCustomOutboundsWithKind(node, tag, isSingbox: true);
        foreach (var (obj, isEndpoint) in extracted)
        {
            var outboundTag = obj["tag"]?.ToString() ?? tag;
            var rawJson = obj.ToJsonString();
            BaseServer4Sbox? serverSbox = isEndpoint
                ? JsonUtils.Deserialize<Endpoints4Sbox>(rawJson) ?? new Endpoints4Sbox()
                : JsonUtils.Deserialize<Outbound4Sbox>(rawJson) ?? new Outbound4Sbox();
            serverSbox.tag = outboundTag;
            if (string.IsNullOrEmpty(serverSbox.type))
            {
                serverSbox.type = obj["type"]?.ToString() ?? "vless";
            }
            serverSbox.detour = obj["detour"]?.ToString();

            if (targetContext != null)
            {
                var key = $"custom:{node.IndexId}:{outboundTag}";
                targetContext.CustomOutboundContent[key] = rawJson;
                targetContext.CustomOutboundMap[serverSbox] = key;
            }

            result.Add(serverSbox);
        }
        return result;
    }

    public async Task<RetResult> GenerateClientCustomSpeedtestConfig(ProfileItem node, int port, string fileName)
    {
        var ret = new RetResult();
        try
        {
            var addressFileName = node.Address;
            if (string.IsNullOrEmpty(addressFileName))
            {
                ret.Msg = ResUI.FailedGenDefaultConfiguration;
                return ret;
            }
            if (!File.Exists(addressFileName))
            {
                addressFileName = Utils.GetConfigPath(addressFileName);
            }
            if (!File.Exists(addressFileName))
            {
                ret.Msg = ResUI.FailedGenDefaultConfiguration;
                return ret;
            }

            var fileContent = await File.ReadAllTextAsync(addressFileName);
            var jsonNode = JsonUtils.ParseJson(fileContent);
            var isV2rayLikeCore = node.CoreType is null or ECoreType.Xray or ECoreType.v2fly or ECoreType.v2fly_v5;
            if (jsonNode is not JsonObject jsonObject || (node.CoreType != ECoreType.sing_box && !isV2rayLikeCore))
            {
                ret.Msg = ResUI.FailedGenDefaultConfiguration;
                return ret;
            }

            var proxyTag = GetProxyOutboundTag(jsonObject);

            if (node.CoreType == ECoreType.sing_box)
            {
                var speedInbound = new JsonObject
                {
                    ["type"] = nameof(EInboundProtocol.mixed),
                    ["tag"] = "speedtest_inbound",
                    ["listen"] = Global.Loopback,
                    ["listen_port"] = port
                };
                jsonObject["inbounds"] = new JsonArray { speedInbound };
                EnsureSingboxOutbounds(jsonObject);

                // Strip shared state/API/log files so speedtest subprocess cannot conflict with main instance
                if (jsonObject["experimental"] is JsonObject experimental)
                {
                    experimental.Remove("clash_api");
                    experimental.Remove("cache_file");
                }
                if (jsonObject["log"] is JsonObject logObj)
                {
                    logObj.Remove("output");
                }

                if (jsonObject["route"] is not JsonObject route)
                {
                    route = new JsonObject();
                    jsonObject["route"] = route;
                }
                if (route["rules"] is not JsonArray rules)
                {
                    rules = [];
                    route["rules"] = rules;
                }
                rules.Insert(0, new JsonObject
                {
                    ["inbound"] = JsonUtils.SerializeToArray(["speedtest_inbound"]),
                    ["outbound"] = proxyTag
                });
            }
            else
            {
                var speedInbound = new JsonObject
                {
                    ["tag"] = "speedtest_inbound",
                    ["port"] = port,
                    ["listen"] = Global.Loopback,
                    ["protocol"] = nameof(EInboundProtocol.mixed),
                    ["settings"] = new JsonObject
                    {
                        ["udp"] = true,
                        ["auth"] = "noauth"
                    }
                };
                jsonObject["inbounds"] = new JsonArray { speedInbound };
                EnsureV2rayOutbounds(jsonObject);

                // Strip metrics/api/stats/log files so speedtest subprocess cannot conflict with main instance
                jsonObject.Remove("metrics");
                jsonObject.Remove("api");
                jsonObject.Remove("stats");
                if (jsonObject["log"] is JsonObject logObj)
                {
                    logObj.Remove("access");
                    logObj.Remove("error");
                }

                if (jsonObject["routing"] is not JsonObject routing)
                {
                    routing = new JsonObject();
                    jsonObject["routing"] = routing;
                }
                if (routing["rules"] is not JsonArray rules)
                {
                    rules = [];
                    routing["rules"] = rules;
                }
                rules.Insert(0, new JsonObject
                {
                    ["type"] = "field",
                    ["inboundTag"] = JsonUtils.SerializeToArray(["speedtest_inbound"]),
                    ["outboundTag"] = proxyTag
                });
            }

            await File.WriteAllTextAsync(fileName, JsonUtils.Serialize(jsonObject));
            ret.Success = true;
            ret.Msg = string.Format(ResUI.SuccessfulConfiguration, "");
            return ret;
        }
        catch (Exception ex)
        {
            Logging.SaveLog(_tag, ex);
            ret.Msg = ResUI.FailedGenDefaultConfiguration;
            return ret;
        }
    }
}

public class CustomServerInfo
{
    public string Address { get; set; } = "0.0.0.0";
    public int Port { get; set; }
    public string Protocol { get; set; } = "Custom";
    public string? Network { get; set; }
    public string? StreamSecurity { get; set; }
    public bool IsJson { get; set; }
    public bool HasEndpoint => !string.IsNullOrEmpty(Address) && Address != "0.0.0.0" && Port > 0;
}
