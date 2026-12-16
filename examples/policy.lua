-- Unknown data is not evidence of automation. The numerical policy is an
-- example and should be tuned against real traffic before enforcement.
local monitored_asns = { [64500] = true }
local monitored_countries = { ["ZZ"] = true }

return function(request)
    if request.stage == "verification" then
        -- webdriver and languages are client-reported hints, not proof.
        if request.webdriver then return { action = "deny", reason = "webdriver" } end
        return { action = "allow", reason = "verification_signals" }
    end
    -- This is a geographic IP classification, not a person's nationality.
    if request.country == "CN" then
        return { action = "challenge", reason = "country_cn" }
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
    local reason = #reasons == 0 and "no_risk_signals" or table.concat(reasons, ",")
    if score >= 2 then return { action = "challenge", reason = reason } end
    return { action = "allow", reason = reason }
end
