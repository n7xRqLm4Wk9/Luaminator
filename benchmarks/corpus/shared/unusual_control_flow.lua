local function search(limit)
    local result = 0
    for outer = 1, limit do
        local inner = 0
        repeat
            inner = inner + 1
            if (outer * inner) % 7 == 0 then
                result = result + outer * 100 + inner
                break
            elseif inner == 5 then
                result = result - outer
                break
            else
                result = result + 1
            end
        until inner >= limit
        if result > 700 then break end
    end
    return result
end
print("flow", search(12), search(3))
