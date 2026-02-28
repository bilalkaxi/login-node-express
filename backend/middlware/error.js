function errorHandler(err, req, res, next) {
    console.error(err.stack);
    res.status(500).json({ Error: "Something went wrong !" })
}

module.exports = errorHandler;