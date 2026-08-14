local function factorial(value)
    if value <= 1 then
        return 1
    end
    return value * factorial(value - 1)
end

local even
local function odd(value)
    if value == 0 then return false end
    return even(value - 1)
end
function even(value)
    if value == 0 then return true end
    return odd(value - 1)
end

print("recursion", factorial(7), even(12), odd(9))
