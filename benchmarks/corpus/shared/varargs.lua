local function inspect(tag, ...)
    local count = select("#", ...)
    local total = 0
    for index = 1, count do
        total = total + select(index, ...)
    end
    return tag, count, total, ...
end

local tag, count, total, first, second, third = inspect("args", 3, 4, 5)
print(tag, count, total, first, second, third)
