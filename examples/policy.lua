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
    local score = 0
    if request.browser == "other" then score = score + 2 end
    if request.client_hint == "mismatch" then score = score + 2 end
    if request.http_headers == "mismatch" then score = score + 2 end
    if request.browser ~= "other" and not request.header_names_truncated then
        local names = {}
        for _, name in ipairs(request.header_names) do names[name] = true end
        if not names["accept-language"] then score = score + 1 end
        if not names["sec-fetch-mode"] then score = score + 1 end
    end
    if request.asn and monitored_asns[request.asn] then score = score + 1 end
    if request.country and monitored_countries[request.country] then score = score + 1 end
    if score >= 2 then return { action = "challenge", reason = "risk_score" } end
    return { action = "allow", reason = "risk_score" }
end
