--@luaminator-vm
local function outer(value)
    local function absolute(input)
        if input < 0 then return -input end
        return input
    end
    local first = absolute(value)
    local second = absolute(value - 9)
    return first + second
end

local function make_offset(offset)
    local function apply(value)
        return value + offset
    end
    return apply
end

local add_seven = make_offset(7)
print("nested", outer(-4), add_seven(8))
