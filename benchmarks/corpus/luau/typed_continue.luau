--!strict
--@luaminator-vm
local function sumOdds(limit: number): number
    local total = 0
    for index = 1, limit do
        if index % 2 == 0 then
            continue
        end
        total += index
    end
    return total
end
print("typed", sumOdds(11))
