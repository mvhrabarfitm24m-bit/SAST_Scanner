# Use official Python image (slim for smaller size)
FROM python:3.12-slim

# Set working directory
WORKDIR /app

# Copy only necessary files
COPY SAST_Scanner/sast_scanner.py .

# Create a non-root user and switch to it
RUN useradd -m sastuser

# Make sure /app is owned by the non-root user
RUN chown sastuser:sastuser /app

# Change a user to use
USER sastuser

# Set entrypoint (adjust if your script needs args)
ENTRYPOINT ["python", "sast_scanner.py"]
CMD ["--help"]