using Microsoft.AspNetCore.Mvc;
using LoginApp.Data;
using BCrypt.Net;

namespace LoginApp.Controllers
{
    [ApiController]
    [Route("api/[controller]")]
    public class AuthController : ControllerBase
    {
        private readonly AppDbContext _context;
        public AuthController(AppDbContext context) => _context = context;

        [HttpPost("register")]
        public IActionResult Register([FromBody] UserDto dto)
        {
            if (_context.Users.Any(u => u.Username == dto.Username))
                return BadRequest(new { message = "Usuário já existe" });

            var user = new User
            {
                Username = dto.Username,
                PasswordHash = BCrypt.Net.BCrypt.HashPassword(dto.Password)
            };
            _context.Users.Add(user);
            _context.SaveChanges();
            return Ok(new { message = "Usuário cadastrado com sucesso!" });
        }

        [HttpPost("login")]
        public IActionResult Login([FromBody] UserDto dto)
        {
            var user = _context.Users.FirstOrDefault(u => u.Username == dto.Username);
            if (user == null || !BCrypt.Net.BCrypt.Verify(dto.Password, user.PasswordHash))
                return Unauthorized(new { message = "Usuário ou senha inválidos" });

            return Ok(new { message = "Login realizado com sucesso!" });
        }
    }

    public class UserDto
    {
        public string Username { get; set; } = "";
        public string Password { get; set; } = "";
    }
}