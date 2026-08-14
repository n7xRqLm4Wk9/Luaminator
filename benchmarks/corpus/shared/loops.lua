--@luaminator-vm
local function calculate(limit)
    local total = 0
    for index = 1, limit do
        if index % 2 == 0 then
            total = total + index * 2
        else
            total = total - index
        end
    end
    local cursor = 0
    while cursor < limit do
        cursor = cursor + 1
        if cursor == 4 then break end
        total = total + cursor
    end
    repeat
        total = total - 1
        limit = limit - 1
    until limit <= 2
    return total
end
print("loops", calculate(8), calculate(3))
