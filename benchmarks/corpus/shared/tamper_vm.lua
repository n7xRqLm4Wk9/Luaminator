--@luaminator-vm
local function protected_total(value)
    local total = value + 17
    for index = 1, 4 do
        total = total + index
    end
    if total > 100 then total = 100 end
    return total
end
print("tamper", protected_total(3))
