local vector = {}
vector.__index = vector
function vector.new(x, y)
    return setmetatable({x = x, y = y}, vector)
end
function vector.__add(left, right)
    return vector.new(left.x + right.x, left.y + right.y)
end
function vector.__call(value, scale)
    return vector.new(value.x * scale, value.y * scale)
end
function vector.__tostring(value)
    return value.x .. ":" .. value.y
end

local combined = vector.new(2, 3) + vector.new(5, 7)
local scaled = combined(3)
print("metamethods", tostring(combined), tostring(scaled))
