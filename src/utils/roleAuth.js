const roleAuth = (requiredRole) => {
    const allowed = Array.isArray(requiredRole) ? requiredRole : [requiredRole];
    return (req, res, next) => {
        if (!allowed.includes(req.user?.role)) {
            return res.status(403).json({ message: "No autorizado" });
        }
        next();
    };
};

module.exports = roleAuth;