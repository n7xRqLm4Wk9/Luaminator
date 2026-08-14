--!strict
type Entry = {name: string, score: number}
local entries: {Entry} = {
    {name = "alpha", score = 7},
    {name = "beta", score = 11},
    {name = "gamma", score = 13},
}

local function summarize(values: {Entry}): (number, string)
    local total = 0
    local labels = ""
    for _, entry in ipairs(values) do
        total += entry.score
        labels ..= entry.name:sub(1, 1)
    end
    return total, labels
end

local total, labels = summarize(entries)
print("typed-table", total, labels)
