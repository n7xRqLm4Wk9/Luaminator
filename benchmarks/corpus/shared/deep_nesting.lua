local function descend(value)
    local result = value
    if result > 0 then
        result = result + 1
        do
            if result > 1 then
                result = result + 2
                do
                    if result > 2 then
                        result = result + 3
                        do
                            if result > 3 then
                                result = result + 4
                                do
                                    if result > 4 then
                                        result = result + 5
                                        do
                                            if result > 5 then
                                                result = result + 6
                                                do
                                                    if result > 6 then
                                                        result = result + 7
                                                        do
                                                            if result > 7 then
                                                                result = result + 8
                                                                do
                                                                    if result > 8 then
                                                                        result = result + 9
                                                                        do
                                                                            if result > 9 then
                                                                                result = result + 10
                                                                            end
                                                                        end
                                                                    end
                                                                end
                                                            end
                                                        end
                                                    end
                                                end
                                            end
                                        end
                                    end
                                end
                            end
                        end
                    end
                end
            end
        end
    end
    return result
end
print("deep", descend(1), descend(0))
