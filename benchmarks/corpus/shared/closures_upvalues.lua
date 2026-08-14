local function make_counter(start)
    local value = start
    return function(step)
        value = value + step
        return value
    end
end

local first = make_counter(10)
local second = make_counter(-2)
print("closures", first(2), first(3), second(5), first(-1), second(4))
