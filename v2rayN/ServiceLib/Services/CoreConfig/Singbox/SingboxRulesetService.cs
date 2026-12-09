namespace ServiceLib.Services.CoreConfig;

public partial class CoreConfigSingboxService
{
    private void ConvertGeo2Ruleset()
    {
        var ruleSets = new List<string>();
        ConvertRuleListGeo2Ruleset(_coreConfig.route.rules, ruleSets);
        ConvertRuleListGeo2Ruleset(_coreConfig.dns?.rules, ruleSets);

        foreach (var dnsRule in _coreConfig.dns?.rules.Where(t => t.rule_set?.Count > 0).ToList() ?? [])
        {
            if (dnsRule.rule_set != null)
            {
                ruleSets.AddRange(dnsRule.rule_set);
            }
        }
        //rules in rules
        foreach (var item in _coreConfig.dns?.rules.Where(t => t.rules?.Count > 0).Select(t => t.rules).ToList() ?? [])
        {
            foreach (var item2 in item ?? [])
            {
                if (item2.rule_set != null)
                {
                    ruleSets.AddRange(item2.rule_set);
                }
            }
        }

        var (builtRuleSets, containRemoteRuleset) = BuildRulesets(_config, context, ruleSets);
        _coreConfig.route.rule_set = builtRuleSets;

        if (containRemoteRuleset)
        {
            _coreConfig.http_clients ??= [];
            _coreConfig.http_clients.Add(new()
            {
                tag = Global.SingboxSrsDownloadHttpClientTag,
                detour = Global.ProxyTag,
            });
        }
    }

    internal static void ConvertRuleListGeo2Ruleset(IEnumerable<Rule4Sbox>? rules, List<string> ruleSets)
    {
        if (rules == null)
        {
            return;
        }

        const string geosite = "geosite";
        const string geoip = "geoip";
        foreach (var rule in rules.Where(t => t.geosite?.Count > 0).ToList())
        {
            rule.rule_set ??= [];
            rule.rule_set.AddRange(rule.geosite?.Select(t => $"{geosite}-{t}") ?? []);
            rule.geosite = null;
            ruleSets.AddRange(rule.rule_set);
        }
        foreach (var rule in rules.Where(t => t.geoip?.Count > 0).ToList())
        {
            rule.rule_set ??= [];
            rule.rule_set.AddRange(rule.geoip?.Select(t => $"{geoip}-{t}") ?? []);
            rule.geoip = null;
            ruleSets.AddRange(rule.rule_set);
        }
    }

    internal static (List<Ruleset4Sbox> RuleSets, bool ContainRemote) BuildRulesets(
        Config config,
        CoreConfigContext context,
        IEnumerable<string> ruleSetTags)
    {
        const string geosite = "geosite";
        List<Ruleset4Sbox> customRulesets = [];

        var routing = context?.RoutingItem;
        if (routing != null && routing.CustomRulesetPath4Singbox.IsNotEmpty())
        {
            var result = EmbedUtils.LoadResource(routing.CustomRulesetPath4Singbox);
            if (result.IsNotEmpty())
            {
                customRulesets = (JsonUtils.Deserialize<List<Ruleset4Sbox>>(result) ?? [])
                    .Where(t => t.tag != null)
                    .Where(t => t.type != null)
                    .Where(t => t.format != null)
                    .ToList();
            }
        }

        var localSrss = Utils.GetBinPath("srss");
        var resolvedRuleSets = new List<Ruleset4Sbox>();
        var containRemoteRuleset = false;
        const string geoip = "geoip";

        foreach (var item in new HashSet<string>(ruleSetTags))
        {
            if (item.IsNullOrEmpty())
            {
                continue;
            }
            var customRuleset = customRulesets.FirstOrDefault(t => t.tag != null && t.tag.Equals(item));
            if (customRuleset is null)
            {
                var pathSrs = Path.Combine(localSrss, $"{item}.srs");
                if (File.Exists(pathSrs))
                {
                    customRuleset = new()
                    {
                        type = "local",
                        format = "binary",
                        tag = item,
                        path = pathSrs,
                    };
                }
                else
                {
                    containRemoteRuleset = true;

                    var srsUrl = string.IsNullOrEmpty(config.ConstItem.SrsSourceUrl)
                        ? Global.SingboxRulesetUrl
                        : config.ConstItem.SrsSourceUrl;

                    customRuleset = new()
                    {
                        type = "remote",
                        format = "binary",
                        tag = item,
                        url = string.Format(srsUrl, item.StartsWith(geosite) ? geosite : geoip, item),
                        http_client = Global.SingboxSrsDownloadHttpClientTag,
                    };
                }
            }
            resolvedRuleSets.Add(customRuleset);
        }

        return (resolvedRuleSets, containRemoteRuleset);
    }
}
