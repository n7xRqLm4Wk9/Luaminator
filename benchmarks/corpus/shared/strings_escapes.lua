local escaped = "line\nquote\"slash\\tab\t"
local long = [=[long [[text]] with ] bracket]=]
local bytes = "\000\001\127\255"
print("strings", #escaped, #long, #bytes, string.byte(bytes, 1), string.byte(bytes, 2), string.byte(bytes, 3), string.byte(bytes, 4))
