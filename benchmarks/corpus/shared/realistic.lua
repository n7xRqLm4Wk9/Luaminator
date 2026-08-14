local catalog = {
    apple = {price = 125, stock = 20},
    bread = {price = 275, stock = 8},
    tea = {price = 450, stock = 5},
}

local function checkout(lines, discount)
    local subtotal = 0
    local fulfilled = 0
    for _, line in ipairs(lines) do
        local item = catalog[line.name]
        if item and item.stock >= line.quantity then
            item.stock = item.stock - line.quantity
            subtotal = subtotal + item.price * line.quantity
            fulfilled = fulfilled + 1
        end
    end
    local saved = math.floor(subtotal * discount / 100)
    return subtotal - saved, saved, fulfilled
end

local total, saved, fulfilled = checkout({
    {name = "apple", quantity = 3},
    {name = "bread", quantity = 2},
    {name = "missing", quantity = 9},
    {name = "tea", quantity = 1},
}, 10)
print("checkout", total, saved, fulfilled, catalog.apple.stock, catalog.bread.stock, catalog.tea.stock)
