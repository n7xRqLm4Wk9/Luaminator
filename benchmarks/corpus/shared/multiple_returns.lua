--@luaminator-vm
local function trio(value)
    return value, value + 1, value + 2
end

local function forward(value)
    return trio(value * 2)
end

local first, second, third = forward(5)
print("returns", first, second, third)
