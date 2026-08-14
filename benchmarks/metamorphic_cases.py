from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class MetamorphicCase:
    case_id: str
    dialects: tuple[str, ...]
    categories: tuple[str, ...]
    variants: tuple[str, ...]


CASES = (
    MetamorphicCase(
        "closures-upvalues-scopes",
        ("lua51", "luau"),
        ("closures", "upvalues", "nested-scopes", "nested-functions"),
        (
            """local function make(start)
    local value = start
    return function(step)
        local delta = step
        do local step = delta; value = value + step end
        return value
    end
end
local first, second = make(5), make(10)
print("closure", first(2), first(3), second(4))
""",
            """local function make(start)
    local state = {value = start}
    local function advance(amount)
        state.value = state.value + amount
        return state.value
    end
    return advance
end
local first = make(5)
local second = make(10)
print("closure", first(2), first(3), second(4))
""",
        ),
    ),
    MetamorphicCase(
        "varargs-multiple-returns-tail",
        ("lua51", "luau"),
        ("varargs", "multiple-returns", "tail-calls"),
        (
            """--@lurith-no-vm
local function emit(prefix, ...) return prefix, ... end
--@lurith-vm
local function forward(...) return emit("values", ...) end
print(forward(2, 3, 4))
""",
            """--@lurith-vm
local function forward(first, second, third)
    return "values", first, second, third
end
print(forward(2, 3, 4))
""",
        ),
    ),
    MetamorphicCase(
        "recursive-functions",
        ("lua51", "luau"),
        ("recursion", "tail-calls", "nested-functions"),
        (
            """local function factorial(value)
    if value <= 1 then return 1 end
    return value * factorial(value - 1)
end
print("recursive", factorial(7))
""",
            """local function factorial(value, accumulator)
    accumulator = accumulator or 1
    if value <= 1 then return accumulator end
    return factorial(value - 1, accumulator * value)
end
print("recursive", factorial(7))
""",
        ),
    ),
    MetamorphicCase(
        "coroutine-yield-resume",
        ("lua51", "luau"),
        ("coroutines", "yield", "unusual-control-flow"),
        (
            """local thread = coroutine.create(function()
    coroutine.yield("first", 2)
    return "second", 4
end)
local ok1, a, b = coroutine.resume(thread)
local ok2, c, d = coroutine.resume(thread)
print("coroutine", ok1 and a, b, ok2 and c, d)
""",
            """local run = coroutine.wrap(function()
    coroutine.yield("first", 2)
    return "second", 4
end)
local a, b = run()
local c, d = run()
print("coroutine", a, b, c, d)
""",
        ),
    ),
    MetamorphicCase(
        "metamethods",
        ("lua51", "luau"),
        ("metamethods", "tables", "methods"),
        (
            """local vector = {}; vector.__index = vector
function vector.new(x, y) return setmetatable({x=x, y=y}, vector) end
function vector.__add(left, right) return vector.new(left.x+right.x, left.y+right.y) end
function vector.__tostring(value) return value.x .. ":" .. value.y end
local value = vector.new(2, 3) + vector.new(5, 7)
print("meta", tostring(value))
""",
            """local vector = {}; vector.__index = vector
function vector.new(x, y) return setmetatable({x=x, y=y}, vector) end
function vector.__call(left, right) return vector.new(left.x+right.x, left.y+right.y) end
function vector.__tostring(value) return value.x .. ":" .. value.y end
local add = setmetatable({}, {__call=function(_, left, right) return left(right) end})
local value = add(vector.new(2, 3), vector.new(5, 7))
print("meta", tostring(value))
""",
        ),
    ),
    MetamorphicCase(
        "numeric-edge-cases",
        ("lua51", "luau"),
        ("numeric-edge-cases", "nan", "infinity", "precision"),
        (
            """local nan = 0 / 0
local infinity = 1 / 0
local precise = 9007199254740991 - 9007199254740990
print("numbers", nan ~= nan, infinity == math.huge, precise == 1, 0x10 + 1 == 17)
""",
            """local zero = 0
local nan = zero / zero
local infinity = math.huge
local precise = (9007199254740991 + 1) - 9007199254740991
print("numbers", not (nan == nan), infinity > 1e308, precise == 1, 17 == 0x11)
""",
        ),
    ),
    MetamorphicCase(
        "strings-escapes-large",
        ("lua51", "luau"),
        ("strings", "escapes", "large-strings"),
        (
            """local text = "line\\nquote\\\"slash\\\\"
local bytes = "\\000\\001\\127\\255"
local large = [=[abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz0123456789]=]
print("strings", #text, #bytes, string.byte(bytes,1), string.byte(bytes,4), #large)
""",
            """local text = table.concat({"line", string.char(10), "quote", string.char(34), "slash", string.char(92)})
local bytes = string.char(0, 1, 127, 255)
local large = "abcdefghijklmnopqrstuvwxyz0123456789" .. "abcdefghijklmnopqrstuvwxyz0123456789"
print("strings", string.len(text), string.len(bytes), bytes:byte(1), bytes:byte(4), string.len(large))
""",
        ),
    ),
    MetamorphicCase(
        "loop-control-flow",
        ("lua51", "luau"),
        ("loops", "break", "repeat", "unusual-control-flow"),
        (
            """local total = 0
for outer = 1, 8 do
    local inner = 0
    repeat
        inner = inner + 1
        if inner == 3 then break end
        total = total + outer + inner
    until inner > 9
end
print("flow", total)
""",
            """local total, outer = 0, 1
while outer <= 8 do
    local inner = 1
    while inner < 3 do
        total = total + outer + inner
        inner = inner + 1
    end
    outer = outer + 1
end
print("flow", total)
""",
        ),
    ),
    MetamorphicCase(
        "forced-vm-core",
        ("lua51", "luau"),
        ("forced-vm", "branches", "loops", "compound-state"),
        (
            """--@lurith-vm
local function calculate(limit)
    local total = 0
    for index = 1, limit do
        if index % 2 == 0 then total = total + index * 2 else total = total - index end
    end
    return total
end
print("forced", calculate(20))
""",
            """--@lurith-vm
local function calculate(limit)
    local total, index = 0, 1
    while index <= limit do
        local even = index % 2 == 0
        total = even and (total + index * 2) or (total - index)
        index = index + 1
    end
    return total
end
print("forced", calculate(20))
""",
        ),
    ),
    MetamorphicCase(
        "evaluation-order-methods",
        ("lua51", "luau"),
        ("evaluation-order", "methods", "side-effects"),
        (
            """local log = {}
local object = {value=3}
function object:add(amount) log[#log+1]=amount; self.value=self.value+amount; return self.value end
local result = object:add(2) + object:add(4)
print("order", result, object.value, table.concat(log, ","))
""",
            """local log = {}
local object = {value=3}
local function add(target, amount) log[#log+1]=amount; target.value=target.value+amount; return target.value end
local first = add(object, 2)
local second = add(object, 4)
print("order", first + second, object.value, table.concat(log, ","))
""",
        ),
    ),
    MetamorphicCase(
        "tables-generic-iteration",
        ("lua51", "luau"),
        ("tables", "generic-for", "constructors"),
        (
            """local values = {3, 5, 7, 11, name="prime"}
local total = 0
for index, value in ipairs(values) do total = total + index * value end
print("table", total, values.name)
""",
            """local values = {[1]=3, [2]=5, [3]=7, [4]=11, name="prime"}
local total, index = 0, 1
while values[index] ~= nil do total = total + index * values[index]; index = index + 1 end
print("table", total, values["name"])
""",
        ),
    ),
    MetamorphicCase(
        "macro-compatibility",
        ("lua51", "luau"),
        ("macros", "closures", "obfuscated-branch"),
        (
            """if not LPH_OBFUSCATED then
    LPH_JIT=function(value)return value end
    LPH_NO_VIRTUALIZE=function(value)return value end
end
local first=LPH_JIT(function(x)return x+1 end)
local second=LPH_NO_VIRTUALIZE(function(x)return x*2 end)
print("macro",first(4),second(5))
""",
            """local first=function(x)return x+1 end
local second=function(x)return x*2 end
do print("macro",first(4),second(5)) end
""",
        ),
    ),
    MetamorphicCase(
        "luau-typed-continue",
        ("luau",),
        ("luau-types", "continue", "compound-assignment"),
        (
            """--!strict
local function sum(limit: number): number
    local total = 0
    for index = 1, limit do
        if index % 2 == 0 then continue end
        total += index
    end
    return total
end
print("luau", sum(11))
""",
            """--!strict
local function sum(limit: number): number
    local total, index = 0, 1
    while index <= limit do
        if index % 2 ~= 0 then total = total + index end
        index = index + 1
    end
    return total
end
print("luau", sum(11))
""",
        ),
    ),
)


def corpus_fingerprint() -> str:
    material = [
        {
            "case_id": case.case_id,
            "dialects": case.dialects,
            "categories": case.categories,
            "variants": case.variants,
        }
        for case in CASES
    ]
    return hashlib.sha256(json.dumps(material, sort_keys=True).encode()).hexdigest()
