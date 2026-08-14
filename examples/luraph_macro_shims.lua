-- Optional passthrough shims for running source before Lurith processes it.
-- Keep these globals inside the LPH_OBFUSCATED guard. Lurith removes the block.
if not LPH_OBFUSCATED then
    LPH_JIT = function(value)
        return value
    end
    LPH_JIT_MAX = function(value)
        return value
    end
    LPH_NO_VIRTUALIZE = function(value)
        return value
    end
    -- A passthrough runtime cannot know a call site's source line. Lurith replaces
    -- LPH_LINE with the real original line during compilation.
    LPH_LINE = 0
end
