-- Unknown data is not evidence of automation. The numerical policy is an
-- example and should be tuned against real traffic before enforcement.
local check_countries = { CN = true, SG = true, US = true }
local monitored_asns = { [64500] = true }
local monitored_countries = { ["ZZ"] = true }

-- Screen dimensions in CSS pixels. Build the lookup once per worker. Only
-- complete pairs are recognized: two independently known sides are not enough.
local screens = {}
local function register(short, long)
    local row = screens[short]
    if not row then
        row = {}
        screens[short] = row
    end
    row[long] = true
end

-- Display modes, including legacy, laptop, ultrawide and high-DPI panels.
-- Group by short edge. Round each scaled edge separately, as browsers do.
local panels = {
    [480] = {640, 720, 800, 854}, [540] = {960}, [576] = {720, 1024},
    [600] = {800, 960, 1000, 1024, 1080, 1280}, [640] = {960, 1024},
    [720] = {960, 1080, 1152, 1280, 1440}, [768] = {1024, 1152, 1280, 1360, 1366, 1368},
    [800] = {1200, 1280, 1360, 1366, 1400}, [810] = {1440}, [854] = {1280},
    [864] = {1152, 1280, 1536, 1600}, [900] = {1280, 1400, 1440, 1600}, [912] = {1368, 1536},
    [960] = {1280, 1440, 1536, 1920}, [1000] = {1500, 1600},
    [1024] = {1280, 1360, 1366, 1440, 1600}, [1050] = {1400, 1680},
    [1080] = {1440, 1920, 2048, 2160, 2280, 2340, 2400, 2460, 2520, 2560, 3840}, [1112] = {1710},
    [1120] = {1680}, [1152] = {1536, 1728, 1920, 2048},
    [1200] = {1600, 1800, 1920, 2000, 2048, 2560, 3840}, [1248] = {2496},
    [1280] = {1600, 1920, 2048, 2160}, [1350] = {2160, 2400}, [1400] = {2100, 2240},
    [1440] = {1920, 2160, 2304, 2560, 2880, 2960, 3040, 3088, 3120, 3168, 3200, 3360, 3440, 5120},
    [1504] = {2256}, [1536] = {2048, 2304, 2560}, [1600] = {2400, 2560, 3840},
    [1620] = {2880, 3840}, [1664] = {2560}, [1668] = {2224, 2388}, [1680] = {2520},
    [1800] = {2700, 2880, 3200}, [1824] = {2736}, [1864] = {2880},
    [1920] = {2560, 2880, 3000, 3072}, [1964] = {3024}, [2000] = {3000, 3200},
    [2048] = {2560, 2732, 3072}, [2160] = {3240, 3456, 3840, 4096, 5120, 7680}, [2234] = {3456},
    [2304] = {4096}, [2400] = {3600, 3840}, [2520] = {4480}, [2560] = {3840}, [2880] = {5120},
    [3200] = {5120}, [3384] = {6016}, [3456] = {6144}, [4320] = {7680, 8192},
}
local scales = {100, 110, 120, 125, 140, 150, 160, 175, 180, 200, 225, 250, 275, 300, 350, 400, 450, 500}
for short, widths in pairs(panels) do
    for _, scale in ipairs(scales) do
        local height = math.floor(short * 100 / scale + 0.5)
        if height >= 480 then
            for _, width in ipairs(widths) do
                register(height, math.floor(width * 100 / scale + 0.5))
            end
        end
    end
end

-- Logical sizes already include scaling. Keep mobile pairs explicit because
-- Android display density and aspect ratios vary even at the same CSS width.
local logical = {
    [240] = {320, 360, 400, 432}, [280] = {640, 653}, [300] = {670},
    [320] = {480, 533, 534, 568, 570, 640, 658, 676, 693, 694, 709, 710, 711, 712, 714, 716, 717, 718,
             729},
    [329] = {723}, [331] = {735}, [339] = {735, 753}, [344] = {844, 882}, [345] = {883},
    [346] = {783}, [348] = {755}, [351] = {777, 779}, [353] = {745, 780, 783},
    [358] = {794, 795, 797}, [359] = {789},
    [360] = {512, 591, 595, 600, 640, 668, 669, 672, 685, 690, 697, 720, 732, 740, 747, 748, 760, 770,
             771, 772, 780, 782, 785, 788, 791, 792, 796, 798, 799, 800, 802, 803, 804, 805, 806, 810,
             812, 814, 820, 825, 832, 840, 880},
    [361] = {722, 801}, [362] = {780, 782, 795, 804}, [364] = {793, 801, 818}, [365] = {798, 814},
    [366] = {801, 813, 816}, [367] = {814}, [370] = {800, 813, 816, 820, 822}, [371] = {830, 843},
    [372] = {827}, [373] = {818}, [375] = {667, 812, 814, 828, 852, 854}, [376] = {831, 835},
    [377] = {831, 832}, [381] = {842, 846}, [382] = {849},
    [384] = {640, 683, 768, 792, 800, 824, 832, 851, 852, 854, 857, 873, 896},
    [385] = {833, 854, 858}, [387] = {872}, [388] = {838, 847, 862}, [389] = {863},
    [390] = {844, 867}, [391] = {849, 875},
    [393] = {786, 808, 818, 830, 851, 852, 853, 860, 864, 870, 873, 875, 876, 886, 895},
    [394] = {853}, [396] = {738, 879}, [400] = {640, 711, 800, 850, 866, 889, 890, 900, 912},
    [402] = {874}, [403] = {882}, [406] = {880}, [407] = {904}, [408] = {907},
    [411] = {731, 823, 846, 869, 891, 914},
    [412] = {732, 736, 784, 823, 824, 846, 869, 880, 883, 892, 912, 914, 915, 918, 919, 922, 924, 933,
             960},
    [414] = {736, 828, 896}, [420] = {742, 934},
    [424] = {848, 918, 937, 942, 944, 945, 946, 948, 965}, [428] = {926, 928}, [430] = {932},
    [432] = {936, 956, 959, 960}, [433] = {960}, [435] = {965}, [440] = {956},
    [450] = {975, 1000, 1025}, [451] = {1003}, [461] = {1024, 1030}, [468] = {1040},
    [480] = {1094}, [491] = {1091}, [501] = {1116, 1141}, [512] = {717}, [521] = {1128, 1157},
    [534] = {854, 894}, [581] = {930, 1031, 1033}, [585] = {936}, [601] = {962, 1007, 1336},
    [610] = {976}, [615] = {1093}, [618] = {1098}, [635] = {1129}, [640] = {1136}, [653] = {1045},
    [669] = {1115}, [670] = {1072}, [673] = {841}, [686] = {1098, 1220}, [690] = {829},
    [691] = {829}, [692] = {1229}, [693] = {1106}, [712] = {1138}, [720] = {1000, 1136},
    [728] = {1024, 1366}, [744] = {1133}, [752] = {1280}, [753] = {1205}, [758] = {1348},
    [765] = {1360}, [768] = {976, 1184}, [769] = {1366}, [792] = {1408}, [800] = {1334, 1340},
    [810] = {1080}, [813] = {1444}, [816] = {1536}, [818] = {1245}, [820] = {1180}, [824] = {1536},
    [828] = {1792}, [831] = {1477}, [834] = {1210}, [852] = {1600}, [854] = {1310},
    [860] = {1440, 1600}, [865] = {1536}, [884] = {1104}, [900] = {1366}, [902] = {1603},
    [915] = {1463}, [918] = {1632}, [922] = {1474}, [943] = {1676}, [945] = {1512}, [948] = {1685},
    [956] = {1470}, [960] = {2294}, [965] = {1715}, [979] = {1739}, [982] = {1746}, [983] = {1710},
    [991] = {1762}, [1010] = {1680}, [1024] = {1364}, [1025] = {1366}, [1032] = {1376, 1920},
    [1040] = {1920}, [1050] = {1920}, [1067] = {1708}, [1087] = {1739}, [1098] = {1952},
    [1107] = {1710}, [1112] = {1977, 2048}, [1119] = {1989}, [1235] = {2195}, [1264] = {2246},
    [1329] = {2056}, [1330] = {2048}, [1392] = {2560}, [1400] = {2560}, [2112] = {3840},
}
for short, widths in pairs(logical) do
    for _, long in ipairs(widths) do register(short, long) end
end

local function standard_screen(width, height)
    if width == height or width == 0 or height == 0 then return false end
    if width > height then width, height = height, width end
    return screens[width] and screens[width][height]
end

-- Leave downloads, assets and health probes under the ordinary policy.
-- Both extensionless pages and the old site's HTML URLs are navigable.
local function page_path(path)
    if path == "/healthz" or path:match("^/mod/%d+/download/?$") then return false end
    if path:match("^/_app/") or path:match("^/static/") or path:match("^/assets/") then return false end
    local extension = path:match("%.([^./]+)/?$")
    return not extension or extension == "html"
end

return function(request)
    if request.webdriver then return { action = "deny", reason = "webdriver" } end
    if request.stage == "browser_check" then
        if not standard_screen(request.screen_width, request.screen_height) then
            return { action = "challenge", reason = "unrecognized_screen_size" }
        end
        return { action = "allow", reason = "browser_check_signals" }
    end
    if request.stage == "verification" then
        return { action = "allow", reason = "verification_signals" }
    end
    local score = 0
    local reasons = {}
    local function add(points, reason)
        score = score + points
        reasons[#reasons + 1] = reason
    end
    if request.browser == "other" then add(2, "unrecognized_browser") end
    if request.client_hint == "mismatch" then add(2, "client_hint_mismatch") end
    if request.http_headers == "mismatch" then add(2, "headers_mismatch") end
    if request.browser ~= "other" and not request.header_names_truncated then
        local names = {}
        for _, name in ipairs(request.header_names) do names[name] = true end
        if not names["accept-language"] then add(1, "missing_accept_language") end
        if not names["sec-fetch-mode"] then add(1, "missing_fetch_mode") end
    end
    if request.asn and monitored_asns[request.asn] then add(1, "monitored_asn") end
    if request.country and monitored_countries[request.country] then add(1, "monitored_country") end
    if request.website and request.method == "GET" and request.direct
        and check_countries[request.country] and page_path(request.path) then
        return { action = "check", reason = "direct_network_profile" }
    end
    local reason = #reasons == 0 and "no_risk_signals" or table.concat(reasons, ",")
    if score >= 2 then return { action = "challenge", reason = reason } end
    return { action = "allow", reason = reason }
end
