--@luaminator-vm
local function score(base, multiplier)
    local total = 17
    for _ = 1, multiplier do
        total = total + base
    end
    if total > 1000000 then total = 1000000 end
    return total
end

local checksum = 0
for iteration = 1, 10000 do
    checksum = checksum + score(iteration % 97, 3)
end
print("workload", checksum)
